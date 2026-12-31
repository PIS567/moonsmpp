///|
/// Parsed SMPP v3.4 / v5.0 time representation (`YYMMDDhhmmsstnnp`).
///
/// Reference: SMPP Protocol Specification v3.4 Section 7.1 (Time Format).
/// - Absolute time ends with `+` or `-` (quarter-hour UTC offset `00..=48`).
/// - Relative time ends with `R` (`tenths == 0`, `offset_quarters == 0`).
#derive(Eq, Debug)
pub(all) enum SmppTime {
  Immediate
  Absolute(
    year~ : Int32,
    month~ : Int32,
    day~ : Int32,
    hour~ : Int32,
    minute~ : Int32,
    second~ : Int32,
    tenths~ : Int32,
    offset_quarters~ : Int32,
    positive_offset~ : Bool,
  )
  Relative(
    years~ : Int32,
    months~ : Int32,
    days~ : Int32,
    hours~ : Int32,
    minutes~ : Int32,
    seconds~ : Int32,
  )
}

///|
fn parse_dec_digit(ch : Char, field : String) -> Int32 raise SmppError {
  let code = ch.to_int()
  if code >= 48 && code <= 57 {
    code - 48
  } else {
    raise InvalidFieldValue(
      field~,
      reason="expected ASCII digit, found '\{ch}'",
    )
  }
}

///|
fn parse_two_digits(
  chars : Array[Char],
  offset : Int32,
  field : String,
) -> Int32 raise SmppError {
  let d0 = parse_dec_digit(chars[offset], field)
  let d1 = parse_dec_digit(chars[offset + 1], field)
  d0 * 10 + d1
}

///|
fn is_leap_year_2000(yy : Int32) -> Bool {
  let full = 2000 + yy
  (full % 4 == 0 && full % 100 != 0) || full % 400 == 0
}

///|
fn days_in_month_2000(yy : Int32, mm : Int32) -> Int32 {
  match mm {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31
    4 | 6 | 9 | 11 => 30
    2 => if is_leap_year_2000(yy) { 29 } else { 28 }
    _ => 0
  }
}

///|
fn write_two_digits(sb : StringBuilder, v : Int32) -> Unit {
  sb.write_char((48 + v / 10 % 10).unsafe_to_char())
  sb.write_char((48 + v % 10).unsafe_to_char())
}

///|
/// Parses and strictly validates an SMPP v3.4/v5.0 `schedule_delivery_time` or
/// `validity_period` string (`""` or exact 16-char `YYMMDDhhmmsstnnp`).
pub fn parse_smpp_time(raw : String) -> SmppTime raise SmppError {
  if raw.length() == 0 {
    return Immediate
  }
  let chars = raw.to_array()
  if chars.length() != 16 {
    raise InvalidFieldValue(
      field="smpp_time",
      reason="expected empty string or 16 chars YYMMDDhhmmsstnnp, got \{chars.length()}",
    )
  }
  let yy = parse_two_digits(chars, 0, "smpp_time.year")
  let mm = parse_two_digits(chars, 2, "smpp_time.month")
  let dd = parse_two_digits(chars, 4, "smpp_time.day")
  let hh = parse_two_digits(chars, 6, "smpp_time.hour")
  let mi = parse_two_digits(chars, 8, "smpp_time.minute")
  let ss = parse_two_digits(chars, 10, "smpp_time.second")
  let tenths = parse_dec_digit(chars[12], "smpp_time.tenths")
  let nn = parse_two_digits(chars, 13, "smpp_time.offset")
  let p = chars[15]
  match p {
    '+' | '-' => {
      if mm < 1 || mm > 12 {
        raise InvalidFieldValue(
          field="smpp_time.month",
          reason="absolute month must be 01..12, got \{mm}",
        )
      }
      let max_day = days_in_month_2000(yy, mm)
      if dd < 1 || dd > max_day {
        raise InvalidFieldValue(
          field="smpp_time.day",
          reason="day \{dd} out of range 01..\{max_day} for 20\{yy}-\{mm}",
        )
      }
      if hh > 23 {
        raise InvalidFieldValue(
          field="smpp_time.hour",
          reason="absolute hour must be 00..23, got \{hh}",
        )
      }
      if mi > 59 {
        raise InvalidFieldValue(
          field="smpp_time.minute",
          reason="absolute minute must be 00..59, got \{mi}",
        )
      }
      if ss > 59 {
        raise InvalidFieldValue(
          field="smpp_time.second",
          reason="absolute second must be 00..59, got \{ss}",
        )
      }
      if nn > 48 {
        raise InvalidFieldValue(
          field="smpp_time.offset",
          reason="UTC offset quarters must be 00..48, got \{nn}",
        )
      }
      Absolute(
        year=yy,
        month=mm,
        day=dd,
        hour=hh,
        minute=mi,
        second=ss,
        tenths~,
        offset_quarters=nn,
        positive_offset=p == '+',
      )
    }
    'R' => {
      if tenths != 0 || nn != 0 {
        raise InvalidFieldValue(
          field="smpp_time.relative",
          reason="relative time requires t=0 and nn=00 per SMPP v3.4 Section 7.1.2",
        )
      }
      Relative(years=yy, months=mm, days=dd, hours=hh, minutes=mi, seconds=ss)
    }
    _ =>
      raise InvalidFieldValue(
        field="smpp_time.suffix",
        reason="expected '+', '-', or 'R' at index 15, got '\{p}'",
      )
  }
}

///|
/// Formats an `SmppTime` back to its canonical SMPP wire string (`""` or 16 chars).
pub fn SmppTime::format_wire(self : SmppTime) -> String {
  match self {
    Immediate => ""
    Absolute(
      year~,
      month~,
      day~,
      hour~,
      minute~,
      second~,
      tenths~,
      offset_quarters~,
      positive_offset~,
    ) => {
      let sb = StringBuilder()
      write_two_digits(sb, year)
      write_two_digits(sb, month)
      write_two_digits(sb, day)
      write_two_digits(sb, hour)
      write_two_digits(sb, minute)
      write_two_digits(sb, second)
      sb.write_char((48 + tenths % 10).unsafe_to_char())
      write_two_digits(sb, offset_quarters)
      sb.write_char(if positive_offset { '+' } else { '-' })
      sb.to_string()
    }
    Relative(years~, months~, days~, hours~, minutes~, seconds~) => {
      let sb = StringBuilder()
      write_two_digits(sb, years)
      write_two_digits(sb, months)
      write_two_digits(sb, days)
      write_two_digits(sb, hours)
      write_two_digits(sb, minutes)
      write_two_digits(sb, seconds)
      sb.write_string("000R")
      sb.to_string()
    }
  }
}

///|
/// Formats `SmppTime` into a human-friendly ISO-8601 string (or ISO duration for relative times).
pub fn SmppTime::format_iso(self : SmppTime) -> String {
  match self {
    Immediate => "IMMEDIATE"
    Absolute(
      year~,
      month~,
      day~,
      hour~,
      minute~,
      second~,
      tenths~,
      offset_quarters~,
      positive_offset~,
    ) => {
      let sb = StringBuilder()
      sb.write_string("20")
      write_two_digits(sb, year)
      sb.write_char('-')
      write_two_digits(sb, month)
      sb.write_char('-')
      write_two_digits(sb, day)
      sb.write_char('T')
      write_two_digits(sb, hour)
      sb.write_char(':')
      write_two_digits(sb, minute)
      sb.write_char(':')
      write_two_digits(sb, second)
      if tenths > 0 {
        sb.write_char('.')
        sb.write_char((48 + tenths % 10).unsafe_to_char())
      }
      let total_mins = offset_quarters * 15
      let off_h = total_mins / 60
      let off_m = total_mins % 60
      sb.write_char(if positive_offset { '+' } else { '-' })
      write_two_digits(sb, off_h)
      sb.write_char(':')
      write_two_digits(sb, off_m)
      sb.to_string()
    }
    Relative(years~, months~, days~, hours~, minutes~, seconds~) =>
      "P\{years}Y\{months}M\{days}DT\{hours}H\{minutes}M\{seconds}S"
  }
}

///|
/// Converts a `Relative` SMPP duration to approximate seconds (365d/year, 30d/month),
/// returning `Some(0L)` for `Immediate` and `None` for `Absolute`.
pub fn SmppTime::relative_seconds(self : SmppTime) -> Int64? {
  match self {
    Immediate => Some(0L)
    Absolute(..) => None
    Relative(years~, months~, days~, hours~, minutes~, seconds~) => {
      let total_days = years.to_int64() * 365L +
        months.to_int64() * 30L +
        days.to_int64()
      Some(
        total_days * 86400L +
        hours.to_int64() * 3600L +
        minutes.to_int64() * 60L +
        seconds.to_int64(),
      )
    }
  }
}
