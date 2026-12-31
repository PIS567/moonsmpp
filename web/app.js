(() => {
  'use strict';

  const decoder = new TextDecoder('utf-8');
  let wasm = null;
  let currentTrace = null;
  let selectedPduIndex = 0;
  let activeSpanIndex = -1;
  let lastSplitHex = '';

  const $ = (id) => document.getElementById(id);

  function pushInput(str) {
    wasm.smpp_input_reset();
    for (const ch of str) {
      wasm.smpp_input_push_char(ch.codePointAt(0));
    }
  }

  function readJsonOutput() {
    const n = wasm.smpp_get_json_len();
    const bytes = new Uint8Array(n);
    for (let i = 0; i < n; i++) bytes[i] = wasm.smpp_get_json_byte(i);
    return JSON.parse(decoder.decode(bytes));
  }

  function readErrorOutput() {
    const n = wasm.smpp_get_error_len();
    const bytes = new Uint8Array(n);
    for (let i = 0; i < n; i++) bytes[i] = wasm.smpp_get_error_byte(i);
    return decoder.decode(bytes);
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function switchTab(tabName) {
    document.querySelectorAll('.tab').forEach((btn) => {
      const on = btn.dataset.tab === tabName;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.panel').forEach((p) => {
      p.classList.toggle('active', p.id === `panel-${tabName}`);
    });
  }

  function renderTrace(trace, description = '') {
    currentTrace = trace;
    selectedPduIndex = 0;
    activeSpanIndex = -1;

    const descEl = $('preset-desc');
    if (description) {
      descEl.textContent = description;
      descEl.classList.remove('hidden');
    } else {
      descEl.classList.add('hidden');
    }

    $('hex-input').value = trace.wire_hex || '';
    $('dissect-error').textContent = '';

    // Metrics
    const totalBytes = (trace.wire_hex ? trace.wire_hex.length / 2 : 0);
    $('m-pdus').textContent = String(trace.pdu_count);
    $('m-bytes').textContent = `${totalBytes} B` + (trace.trailing_bytes > 0 ? ` (+${trace.trailing_bytes}B trailing)` : '');
    $('m-req-resp').textContent = `${trace.audit.request_count} / ${trace.audit.response_count}`;

    const auditCard = $('m-audit-card');
    auditCard.classList.remove('metric-pass', 'metric-fail');
    const errs = trace.audit.error_count;
    const warns = trace.audit.warning_count;
    const totalFindings = trace.audit.findings.length;
    if (totalFindings === 0) {
      $('m-audit').textContent = 'PASS (0 findings)';
      auditCard.classList.add('metric-pass');
    } else {
      $('m-audit').textContent = `${errs} err · ${warns} warn · ${totalFindings} total`;
      auditCard.classList.add('metric-fail');
    }
    $('stream-summary').classList.remove('hidden');

    // Audit tab badge
    const badge = $('audit-tab-badge');
    badge.classList.remove('hidden', 'ok');
    badge.textContent = totalFindings === 0 ? 'PASS' : String(totalFindings);
    if (totalFindings === 0) badge.classList.add('ok');

    // Reassembled multipart messages
    const reasmEl = $('reassembled-banner');
    if (trace.reassembled && trace.reassembled.length > 0) {
      reasmEl.innerHTML = trace.reassembled
        .map(
          (r) =>
            `<div><strong>Reassembled ${r.parts}-part SMS</strong> (${escapeHtml(r.source)} &rarr; ${escapeHtml(r.dest)}): ${escapeHtml(r.text)}</div>`
        )
        .join('');
      reasmEl.classList.remove('hidden');
    } else {
      reasmEl.classList.add('hidden');
    }

    // Issue index per PDU
    const issueByPdu = new Set(trace.audit.findings.map((f) => f.pdu_index));

    // PDU strip
    const strip = $('pdu-strip');
    strip.innerHTML = '';
    trace.pdus.forEach((p, idx) => {
      const btn = document.createElement('button');
      btn.className = 'pdu-pill' + (idx === 0 ? ' selected' : '') + (issueByPdu.has(idx) ? ' has-issue' : '');
      btn.innerHTML = `
        <div class="pdu-pill-top">
          <span>#${idx} · seq ${p.sequence_number}</span>
          <span>${p.total_bytes}B</span>
        </div>
        <div class="pdu-pill-cmd">${escapeHtml(p.command_id)}</div>
      `;
      btn.addEventListener('click', () => selectPdu(idx));
      strip.appendChild(btn);
    });

    if (trace.pdus.length > 0) {
      $('pdu-inspector').classList.remove('hidden');
      selectPdu(0);
    } else {
      $('pdu-inspector').classList.add('hidden');
    }

    renderAuditTab(trace.audit);
  }

  function highlightSpan(spanIdx) {
    activeSpanIndex = spanIdx;
    document.querySelectorAll('.byte-cell.hl').forEach((el) => el.classList.remove('hl'));
    document.querySelectorAll('#span-tbody tr.hl').forEach((el) => el.classList.remove('hl'));
    if (spanIdx < 0 || !currentTrace) {
      $('span-hover-info').textContent = 'Hover or click any field or byte';
      return;
    }
    const pdu = currentTrace.pdus[selectedPduIndex];
    const sp = pdu.spans[spanIdx];
    if (!sp) return;
    $('span-hover-info').textContent = `[${sp.offset}..${sp.offset + sp.length}) ${sp.name} = ${sp.value}`;
    document.querySelectorAll(`.byte-cell[data-span="${spanIdx}"]`).forEach((el) => el.classList.add('hl'));
    const row = document.querySelector(`#span-tbody tr[data-span="${spanIdx}"]`);
    if (row) row.classList.add('hl');
  }

  function selectPdu(idx) {
    if (!currentTrace || !currentTrace.pdus[idx]) return;
    selectedPduIndex = idx;
    document.querySelectorAll('.pdu-pill').forEach((el, i) => el.classList.toggle('selected', i === idx));

    const pdu = currentTrace.pdus[idx];
    $('hex-title').textContent = `#${idx} ${pdu.command_id} (${pdu.total_bytes} bytes, seq=${pdu.sequence_number}, ${pdu.command_status})`;

    // Map each byte offset to span index & section
    const byteOwner = new Array(pdu.total_bytes);
    pdu.spans.forEach((sp, sIdx) => {
      for (let off = sp.offset; off < sp.offset + sp.length && off < pdu.total_bytes; off++) {
        byteOwner[off] = { sIdx, section: sp.section };
      }
    });

    const hexStr = pdu.wire_hex || '';
    const hexGrid = $('hex-grid');
    hexGrid.innerHTML = '';
    for (let rowStart = 0; rowStart < pdu.total_bytes; rowStart += 16) {
      const rowEl = document.createElement('div');
      rowEl.className = 'hex-row';

      const addrEl = document.createElement('span');
      addrEl.className = 'hex-addr';
      addrEl.textContent = rowStart.toString(16).padStart(4, '0');

      const bytesEl = document.createElement('span');
      bytesEl.className = 'hex-bytes';
      let ascii = '';

      for (let col = 0; col < 16; col++) {
        const off = rowStart + col;
        if (off >= pdu.total_bytes) break;
        const pair = hexStr.slice(off * 2, off * 2 + 2);
        const val = parseInt(pair, 16);
        ascii += val >= 32 && val <= 126 ? String.fromCharCode(val) : '.';

        const owner = byteOwner[off] || { sIdx: -1, section: 'body' };
        const cell = document.createElement('span');
        cell.className = `byte-cell byte-${owner.section}`;
        cell.dataset.span = String(owner.sIdx);
        cell.textContent = pair;
        cell.addEventListener('mouseenter', () => highlightSpan(owner.sIdx));
        cell.addEventListener('click', () => {
          highlightSpan(owner.sIdx);
          const tr = document.querySelector(`#span-tbody tr[data-span="${owner.sIdx}"]`);
          if (tr) tr.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        });
        bytesEl.appendChild(cell);
      }

      const asciiEl = document.createElement('span');
      asciiEl.className = 'hex-ascii';
      asciiEl.textContent = ascii;

      rowEl.appendChild(addrEl);
      rowEl.appendChild(bytesEl);
      rowEl.appendChild(asciiEl);
      hexGrid.appendChild(rowEl);
    }

    // Extras: decoded text, DLR, TLV issues
    const extras = $('decoded-extras');
    extras.innerHTML = '';
    if (pdu.decoded_text) {
      extras.innerHTML += `<div class="extra-card"><div class="extra-label">Decoded Payload Text</div><div>${escapeHtml(pdu.decoded_text)}</div></div>`;
    }
    if (pdu.dlr) {
      const d = pdu.dlr;
      extras.innerHTML += `<div class="extra-card"><div class="extra-label">Parsed Appendix B Delivery Receipt</div><div><code>id=${escapeHtml(d.id)}</code> &middot; <strong>${escapeHtml(d.stat)}</strong> &middot; err=<code>${escapeHtml(d.err)}</code> &middot; submit=${escapeHtml(d.submit_date)} &middot; done=${escapeHtml(d.done_date)}</div></div>`;
    }
    if (pdu.tlv_issues && pdu.tlv_issues.length > 0) {
      pdu.tlv_issues.forEach((iss) => {
        extras.innerHTML += `<div class="extra-card issue"><div class="extra-label">TLV Schema Violation (${escapeHtml(iss.tag)} · ${escapeHtml(iss.tag_name)})</div><div>${escapeHtml(iss.reason)}</div></div>`;
      });
    }

    // Span table
    const tbody = $('span-tbody');
    tbody.innerHTML = '';
    pdu.spans.forEach((sp, sIdx) => {
      const tr = document.createElement('tr');
      tr.dataset.span = String(sIdx);
      tr.innerHTML = `
        <td><code>${sp.offset}..${sp.offset + sp.length}</code></td>
        <td>${sp.length}B</td>
        <td><span class="sec-tag sec-${sp.section}">${escapeHtml(sp.section)}</span></td>
        <td><code>${escapeHtml(sp.name)}</code></td>
        <td>${escapeHtml(sp.value)}</td>
      `;
      tr.addEventListener('mouseenter', () => highlightSpan(sIdx));
      tr.addEventListener('click', () => highlightSpan(sIdx));
      tbody.appendChild(tr);
    });
  }

  function renderAuditTab(audit) {
    const banner = $('audit-banner');
    banner.classList.remove('pass', 'fail');
    if (audit.findings.length === 0) {
      banner.classList.add('pass');
      banner.textContent = `PASS — Audited ${audit.total_pdus} PDUs (${audit.request_count} requests, ${audit.response_count} responses) with 0 compliance findings.`;
    } else {
      banner.classList.add('fail');
      banner.textContent = `FINDINGS DETECTED — ${audit.total_pdus} PDUs audited: ${audit.error_count} errors, ${audit.warning_count} warnings, ${audit.findings.length} total findings.`;
    }

    const tbody = $('audit-tbody');
    tbody.innerHTML = '';
    if (audit.findings.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="color: var(--green);">No protocol violations found.</td></tr>';
      return;
    }
    audit.findings.forEach((f) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><span class="sec-tag sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
        <td>#${f.pdu_index}</td>
        <td><code>${f.sequence_number}</code></td>
        <td><code>${escapeHtml(f.code)}</code></td>
        <td>${escapeHtml(f.message)}</td>
        <td><button class="btn btn-chip" data-jump-pdu="${f.pdu_index}">Inspect #${f.pdu_index}</button></td>
      `;
      tr.querySelector('button').addEventListener('click', (ev) => {
        ev.stopPropagation();
        switchTab('dissector');
        selectPdu(f.pdu_index);
      });
      tbody.appendChild(tr);
    });
  }

  function loadPreset(id) {
    if (!wasm) return;
    if (!wasm.smpp_preset(id)) {
      $('dissect-error').textContent = readErrorOutput();
      return;
    }
    const res = readJsonOutput();
    renderTrace(res.trace, `${res.title} — ${res.description}`);
  }

  function runLiveReplay() {
    if (!wasm) return;
    if (!wasm.smpp_run_demo_replay()) {
      $('dissect-error').textContent = readErrorOutput();
      return;
    }
    const trace = readJsonOutput();
    renderTrace(
      trace,
      'Live ESME ↔ SMSC Sans-I/O Session Replay executed inside MoonBit wasm-gc (Bind -> Chinese UCS-2 UDH split -> 17-byte TCP chunk streaming -> out-of-order reassembly -> DLR -> EnquireLink -> Unbind).'
    );
  }

  function dissectInputHex() {
    if (!wasm) return;
    pushInput($('hex-input').value);
    if (!wasm.smpp_dissect_hex()) {
      $('dissect-error').textContent = readErrorOutput();
      return;
    }
    const trace = readJsonOutput();
    renderTrace(trace, '');
  }

  function runSplitSms() {
    if (!wasm) return;
    const src = $('sms-src').value.trim() || 'MoonSMPP';
    const dst = $('sms-dst').value.trim() || '8613800138000';
    const text = $('sms-text').value;
    const mode = parseInt($('sms-mode').value, 10) || 0;
    pushInput(`${src}\n${dst}\n${text}`);
    if (!wasm.smpp_split_sms(mode)) {
      $('split-error').textContent = readErrorOutput();
      return;
    }
    $('split-error').textContent = '';
    const data = readJsonOutput();
    lastSplitHex = data.combined_hex;
    $('btn-send-to-dissector').disabled = !lastSplitHex;

    $('s-coding').textContent = data.data_coding;
    $('s-parts').textContent = `${data.segment_count} (${data.mode})`;
    $('s-septets').textContent = data.can_gsm7 ? `${data.septets} septets` : 'N/A (UCS-2 required)';
    $('s-packed').textContent = data.can_gsm7 ? `${data.packed_gsm7_bytes} bytes` : 'N/A';
    $('split-metrics').classList.remove('hidden');

    if (data.can_gsm7 && data.packed_gsm7_hex) {
      $('packed-hex-out').textContent = data.packed_gsm7_hex;
      $('packed-preview').classList.remove('hidden');
    } else {
      $('packed-preview').classList.add('hidden');
    }

    const list = $('segments-list');
    list.innerHTML = data.segments
      .map(
        (seg) => `
        <div class="card">
          <div class="card-header compact">
            <h3>Part ${seg.index} / ${seg.total} — submit_sm</h3>
            <span class="hint">${seg.wire_bytes}B wire &middot; ${seg.payload_bytes}B payload</span>
          </div>
          <pre class="code-box">${escapeHtml(seg.wire_hex)}</pre>
        </div>
      `
      )
      .join('');
  }

  function runParseDlr() {
    if (!wasm) return;
    pushInput($('dlr-input').value);
    if (!wasm.smpp_parse_dlr()) {
      $('dlr-error').textContent = readErrorOutput();
      $('dlr-out').textContent = '';
      return;
    }
    $('dlr-error').textContent = '';
    $('dlr-out').textContent = JSON.stringify(readJsonOutput(), null, 2);
  }

  function runParseTime() {
    if (!wasm) return;
    pushInput($('time-input').value.trim());
    if (!wasm.smpp_parse_time()) {
      $('time-error').textContent = readErrorOutput();
      $('time-out').textContent = '';
      return;
    }
    $('time-error').textContent = '';
    $('time-out').textContent = JSON.stringify(readJsonOutput(), null, 2);
  }

  function runPackGsm() {
    if (!wasm) return;
    pushInput($('gsm-input').value);
    if (!wasm.smpp_pack_gsm7()) {
      $('gsm-error').textContent = readErrorOutput();
      $('gsm-out').textContent = '';
      return;
    }
    $('gsm-error').textContent = '';
    $('gsm-out').textContent = JSON.stringify(readJsonOutput(), null, 2);
  }

  function bindEvents() {
    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => loadPreset(parseInt(btn.dataset.preset, 10)));
    });

    $('btn-live-replay').addEventListener('click', runLiveReplay);
    $('btn-dissect').addEventListener('click', dissectInputHex);
    $('btn-copy-hex').addEventListener('click', () => {
      navigator.clipboard?.writeText($('hex-input').value);
    });
    $('btn-copy-json').addEventListener('click', () => {
      if (currentTrace) navigator.clipboard?.writeText(JSON.stringify(currentTrace, null, 2));
    });

    $('btn-split').addEventListener('click', runSplitSms);
    $('btn-send-to-dissector').addEventListener('click', () => {
      if (!lastSplitHex) return;
      $('hex-input').value = lastSplitHex;
      switchTab('dissector');
      dissectInputHex();
    });

    document.querySelectorAll('[data-sms-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.dataset.smsSample;
        if (k === 'otp') {
          $('sms-text').value = 'Your MoonSMPP login code is 849201. Do not share.';
        } else if (k === 'long-en') {
          $('sms-text').value =
            'MoonSMPP multipart GSM-7 demo: when an SMS exceeds 160 GSM-7 septets, the encoder splits it into 153-septet segments (UDH-8bit) or 152-septet segments (UDH-16bit) with zero character loss and exact 3GPP TS 23.038 alignment!';
        } else {
          $('sms-text').value =
            '【MoonSMPP 测试】您好，这是一条超过 70 字符的中文与数字混合通知短信，编号 #20261231，将在浏览器内通过纯 MoonBit WebAssembly 自动切分为多条 SMPP submit_sm PDU！🚀';
        }
        runSplitSms();
      });
    });

    $('btn-audit-bad').addEventListener('click', () => loadPreset(5));
    $('btn-audit-replay').addEventListener('click', runLiveReplay);
    $('btn-download-audit').addEventListener('click', () => {
      if (!currentTrace) return;
      const blob = new Blob([JSON.stringify(currentTrace.audit, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'moonsmpp-audit-report.json';
      a.click();
      URL.revokeObjectURL(url);
    });

    $('btn-parse-dlr').addEventListener('click', runParseDlr);
    document.querySelectorAll('[data-dlr-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('dlr-input').value =
          btn.dataset.dlrSample === 'std'
            ? 'id:msg-20261231-001 sub:001 dlvrd:001 submit date:2612311600 done date:2612311601 stat:DELIVRD err:000 text:Payment #9082'
            : 'id:9876543210 sub:001 dlvrd:000 submit date:261231160012 done date:261231160545 stat:UNDELIV err:042 text:Subscriber absent';
        runParseDlr();
      });
    });

    $('btn-parse-time').addEventListener('click', runParseTime);
    document.querySelectorAll('[data-time-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.dataset.timeSample;
        $('time-input').value =
          k === 'abs' ? '261231235959032+' : k === 'rel' ? '000001000000000R' : '260230120000000+';
        runParseTime();
      });
    });

    $('btn-pack-gsm').addEventListener('click', runPackGsm);
    document.querySelectorAll('[data-gsm-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('gsm-input').value = btn.dataset.gsmSample === 'vec' ? 'hellohello' : 'Price: €99 [OK]';
        runPackGsm();
      });
    });
  }

  async function init() {
    bindEvents();
    const statusEl = $('wasm-status');
    try {
      const resp = await fetch('./moonsmpp.wasm');
      if (!resp.ok) throw new Error(`HTTP ${resp.status} loading moonsmpp.wasm`);
      const bytes = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      wasm = instance.exports;
      const kb = (bytes.byteLength / 1024).toFixed(1);
      statusEl.textContent = `wasm-gc ready · ${kb} KB · 0 imports`;
      statusEl.className = 'pill pill-ready';

      // Initial render across tabs
      loadPreset(2);
      runSplitSms();
      runParseDlr();
      runParseTime();
      runPackGsm();
    } catch (err) {
      statusEl.textContent = 'Wasm load failed (requires wasm-gc browser)';
      statusEl.className = 'pill pill-err';
      $('dissect-error').textContent = String(err);
    }
  }

  init();
})();
