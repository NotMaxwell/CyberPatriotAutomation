//! Registry access for the tasks: the Windows API where available, otherwise
//! `reg.exe`.
//!
//! Deciding here rather than at every call site keeps the tasks readable and the
//! fallback in one place, mirroring `RegistryOps` in the C# port.
//!
//! Every write goes through [`pinnacle_core::remediation`], so the run log holds what
//! the value was meant to be, what was written, and what reading it back
//! afterwards returned.

#[cfg(not(windows))]
use pinnacle_core::command;
use pinnacle_core::remediation;

use crate::knowledge::RegValue;
use std::fmt;

/// Write a REG_DWORD, creating the key if needed, and prove the result.
///
/// `why` is what the value is for, in words - it lands in the run log next to
/// the path, so a reader does not have to know what `fDenyTSConnections` means.
pub async fn set_dword_because(
    key: &str,
    name: &str,
    value: u32,
    why: Option<&str>,
) -> Result<(), String> {
    let intent = match why {
        Some(why) => format!("REG_DWORD = {value} ({why})"),
        None => format!("REG_DWORD = {value}"),
    };
    remediation::apply(
        &format!("{key}\\{name}"),
        &intent,
        || async { get_dword(key, name).await.map(|v| v.to_string()) },
        |state| state == value.to_string(),
        &format!("wrote REG_DWORD {value}"),
        || write_dword(key, name, value),
    )
    .await
}

/// Write a REG_DWORD, creating the key if needed.
pub async fn set_dword(key: &str, name: &str, value: u32) -> Result<(), String> {
    set_dword_because(key, name, value, None).await
}

async fn write_dword(key: &str, name: &str, value: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::registry::set_dword(key, name, value)
    }

    #[cfg(not(windows))]
    {
        let (success, _o, error) = command::execute(
            "reg",
            Some(&format!(
                "add \"{key}\" /v {name} /t REG_DWORD /d {value} /f"
            )),
        )
        .await;
        if success {
            Ok(())
        } else {
            Err(error.unwrap_or_else(|| "reg add failed".to_string()))
        }
    }
}

/// Write a REG_SZ, creating the key if needed, and prove the result.
pub async fn set_string(key: &str, name: &str, value: &str) -> Result<(), String> {
    remediation::apply(
        &format!("{key}\\{name}"),
        &format!("REG_SZ = \"{value}\""),
        || async { get_string(key, name).await },
        |state| state == value,
        &format!("wrote REG_SZ \"{value}\""),
        || write_string(key, name, value),
    )
    .await
}

async fn write_string(key: &str, name: &str, value: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::registry::set_string(key, name, value)
    }

    #[cfg(not(windows))]
    {
        let (success, _o, error) = command::execute(
            "reg",
            Some(&format!(
                "add \"{key}\" /v {name} /t REG_SZ /d \"{value}\" /f"
            )),
        )
        .await;
        if success {
            Ok(())
        } else {
            Err(error.unwrap_or_else(|| "reg add failed".to_string()))
        }
    }
}

/// Create a key, with no values under it.
pub async fn create_key(key: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::registry::create_key(key)
    }

    #[cfg(not(windows))]
    {
        let (success, _o, error) =
            command::execute("reg", Some(&format!("add \"{key}\" /f"))).await;
        if success {
            Ok(())
        } else {
            Err(error.unwrap_or_else(|| "reg add failed".to_string()))
        }
    }
}

/// Delete a value, and prove it is gone. A value that is already absent is the
/// desired end state, not a failure.
pub async fn delete_value(key: &str, name: &str) -> Result<(), String> {
    remediation::apply(
        &format!("{key}\\{name}"),
        "value removed",
        // "absent" is the wanted state, so it has to be a readable one rather
        // than the `None` that means "could not look".
        || async {
            match get_dword(key, name).await {
                Some(value) => Some(value.to_string()),
                None => Some(
                    get_string(key, name)
                        .await
                        .unwrap_or_else(|| "absent".to_string()),
                ),
            }
        },
        |state| state == "absent",
        "deleted the value",
        || remove_value(key, name),
    )
    .await
}

async fn remove_value(key: &str, name: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::registry::delete_value(key, name)
    }

    #[cfg(not(windows))]
    {
        let (success, _o, error) =
            command::execute("reg", Some(&format!("delete \"{key}\" /v {name} /f"))).await;
        if success {
            Ok(())
        } else {
            Err(error.unwrap_or_else(|| "reg delete failed".to_string()))
        }
    }
}

/// Does a key exist? `None` when the question could not be answered.
pub async fn key_exists(key: &str) -> Option<bool> {
    #[cfg(windows)]
    {
        Some(crate::native::registry::key_exists(key))
    }

    #[cfg(not(windows))]
    {
        let (success, _o, _e) = command::execute("reg", Some(&format!("query \"{key}\""))).await;
        Some(success)
    }
}

/// Read a REG_DWORD, or `None` when the key or value is absent.
pub async fn get_dword(key: &str, name: &str) -> Option<u32> {
    #[cfg(windows)]
    {
        crate::native::registry::get_dword(key, name)
    }

    #[cfg(not(windows))]
    {
        let (success, output, _e) =
            command::execute("reg", Some(&format!("query \"{key}\" /v {name}"))).await;
        if !success {
            return None;
        }
        // Parsed by the same helper the tests cover, so the fallback cannot
        // drift away from the tested behaviour.
        parse_reg_dword(&output, name)
    }
}

/// Read a REG_SZ, or `None` when the key or value is absent.
pub async fn get_string(key: &str, name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        crate::native::registry::get_string(key, name)
    }

    #[cfg(not(windows))]
    {
        let (success, output, _e) =
            command::execute("reg", Some(&format!("query \"{key}\" /v {name}"))).await;
        if !success {
            return None;
        }
        parse_reg_string(&output, name)
    }
}

/// Read a value with its type. `Some(RegState::Absent)` when the key or value
/// does not exist; `None` only when the read itself failed (see `RegState`).
pub async fn read_value(key: &str, name: &str) -> Option<RegState> {
    #[cfg(windows)]
    {
        match crate::native::registry::get_raw(key, name) {
            Ok(Some((kind, data))) => Some(decode_value(kind, &data)),
            Ok(None) => Some(RegState::Absent),
            Err(_) => None,
        }
    }

    #[cfg(not(windows))]
    {
        let (success, output, _e) =
            command::execute("reg", Some(&format!("query \"{key}\" /v {name}"))).await;
        // reg.exe exits 1 both for "absent" and for "denied", so a failed query
        // cannot be told apart and is reported as "could not read".
        if !success {
            return None;
        }
        parse_reg_query_value(&output, name)
    }
}

/// Does a REG_DWORD hold an expected value?
pub async fn dword_equals(key: &str, name: &str, expected: u32) -> bool {
    get_dword(key, name).await == Some(expected)
}

/// Read the REG_DWORD value named `name` out of `reg query` output.
///
/// `reg query <key> /v <name>` prints the value on its own indented line:
///
/// ```text
/// HKEY_LOCAL_MACHINE\SOFTWARE\...\System
///     dontdisplaylastusername    REG_DWORD    0x1
/// ```
pub fn parse_reg_dword(output: &str, name: &str) -> Option<u32> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3
            && fields[0].eq_ignore_ascii_case(name)
            && fields[1].eq_ignore_ascii_case("REG_DWORD")
        {
            let raw = fields[2];
            let hex = raw.trim_start_matches("0x").trim_start_matches("0X");
            return u32::from_str_radix(hex, 16)
                .ok()
                .or_else(|| raw.parse().ok());
        }
    }
    None
}

/// Read the REG_SZ value named `name` out of `reg query` output.
///
/// Same shape as [`parse_reg_dword`], except the value may contain spaces, so
/// everything after the type column is the value.
pub fn parse_reg_string(output: &str, name: &str) -> Option<String> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3
            && fields[0].eq_ignore_ascii_case(name)
            && fields[1].eq_ignore_ascii_case("REG_SZ")
        {
            return Some(fields[2..].join(" "));
        }
    }
    None
}
/// What a registry value reads as. `Absent` is an answer ("there is no such
/// value"), not a failure; a read that could not be made is `None` at the
/// call site instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegState {
    Absent,
    Dword(u32),
    Sz(String),
    MultiSz(Vec<String>),
    Other(String),
}

/// Must match `impl Display for RegValue` exactly: read-backs are compared to
/// the intent by text.
impl fmt::Display for RegState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegState::Absent => write!(f, "absent"),
            RegState::Dword(v) => write!(f, "REG_DWORD {v}"),
            RegState::Sz(s) => write!(f, "REG_SZ \"{s}\""),
            RegState::MultiSz(items) => {
                write!(f, "REG_MULTI_SZ [")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "\"{item}\"")?;
                }
                write!(f, "]")
            }
            RegState::Other(t) => write!(f, "{t}"),
        }
    }
}

impl From<RegValue> for RegState {
    fn from(value: RegValue) -> Self {
        match value {
            RegValue::Dword(v) => RegState::Dword(v),
            RegValue::Sz(s) => RegState::Sz(s.to_string()),
            RegValue::MultiSz(items) => {
                RegState::MultiSz(items.iter().map(|s| s.to_string()).collect())
            }
        }
    }
}

const KIND_SZ: u32 = 1;
const KIND_EXPAND_SZ: u32 = 2;
const KIND_BINARY: u32 = 3;
const KIND_DWORD: u32 = 4;
const KIND_MULTI_SZ: u32 = 7;
const KIND_QWORD: u32 = 11;

fn kind_name(kind: u32) -> String {
    match kind {
        0 => "REG_NONE".to_string(),
        KIND_SZ => "REG_SZ".to_string(),
        KIND_EXPAND_SZ => "REG_EXPAND_SZ".to_string(),
        KIND_BINARY => "REG_BINARY".to_string(),
        KIND_DWORD => "REG_DWORD".to_string(),
        KIND_MULTI_SZ => "REG_MULTI_SZ".to_string(),
        KIND_QWORD => "REG_QWORD".to_string(),
        other => format!("registry type {other}"),
    }
}

/// Little-endian UTF-16 code units; the registry stores them that way on every
/// Windows target. An odd trailing byte is ignored.
fn utf16_units(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect()
}

/// Decode REG_SZ bytes. The registry does not guarantee a terminating NUL, so
/// the buffer length is the bound as well as the first NUL; scanning for a NUL
/// alone read past the end of the buffer (the old `get_string` defect).
pub fn decode_sz(data: &[u8]) -> String {
    let units = utf16_units(data);
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Decode REG_MULTI_SZ bytes. An empty item is the list terminator, so
/// anything after it is ignored, and a lone NUL or no bytes is an empty list.
pub fn decode_multi_sz(data: &[u8]) -> Vec<String> {
    utf16_units(data)
        .split(|&u| u == 0)
        .take_while(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Encode REG_SZ bytes: the UTF-16 units and a final NUL, which RegSetValueEx
/// wants counted in the size.
pub fn encode_sz(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Encode REG_MULTI_SZ bytes: each item and a NUL, then one more NUL. An empty
/// list is two NUL units, as RegSetValueEx documents ("terminated by two null
/// characters"). An item must be non-empty and contain no NUL, because either
/// would end the list early.
pub fn encode_multi_sz(items: &[&str]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for item in items {
        units.extend(item.encode_utf16());
        units.push(0);
    }
    units.push(0);
    if items.is_empty() {
        units.push(0);
    }
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

/// The registry type code and bytes for a table value, so the native writers
/// and the round-trip test use the same bytes.
pub fn encode_value(value: &RegValue) -> (u32, Vec<u8>) {
    match value {
        RegValue::Dword(v) => (KIND_DWORD, v.to_le_bytes().to_vec()),
        RegValue::Sz(s) => (KIND_SZ, encode_sz(s)),
        RegValue::MultiSz(items) => (KIND_MULTI_SZ, encode_multi_sz(items)),
    }
}

/// Turn a type code and raw bytes into a [`RegState`]. Types the tables never
/// hold become `Other`, which equals no intent, so a write is proved rather
/// than guessed at.
pub fn decode_value(kind: u32, data: &[u8]) -> RegState {
    match kind {
        KIND_DWORD if data.len() >= 4 => {
            RegState::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }
        KIND_DWORD => RegState::Other(format!("REG_DWORD with {} bytes", data.len())),
        KIND_SZ => RegState::Sz(decode_sz(data)),
        KIND_MULTI_SZ => RegState::MultiSz(decode_multi_sz(data)),
        other => RegState::Other(kind_name(other)),
    }
}

/// Read the value named `name`, with its type, out of `reg query` output.
///
/// reg.exe separates its columns with exactly four spaces, so this splits on
/// that rather than on whitespace: `split_whitespace` (as `parse_reg_string`
/// uses) collapses runs of spaces inside a value.
pub fn parse_reg_query_value(output: &str, name: &str) -> Option<RegState> {
    for line in output.lines() {
        let line = line.trim_end_matches('\r').trim_start();
        let mut cols = line.splitn(3, "    ");
        let (Some(n), Some(ty)) = (cols.next(), cols.next()) else {
            continue;
        };
        if !n.eq_ignore_ascii_case(name) {
            continue;
        }
        let data = cols.next().unwrap_or("");
        let ty = ty.trim();
        return if ty.eq_ignore_ascii_case("REG_DWORD") {
            parse_reg_dword(line, name).map(RegState::Dword)
        } else if ty.eq_ignore_ascii_case("REG_SZ") {
            Some(RegState::Sz(data.to_string()))
        } else if ty.eq_ignore_ascii_case("REG_MULTI_SZ") {
            // reg.exe prints items separated by a literal backslash-zero, and
            // an empty list as an empty column.
            Some(RegState::MultiSz(
                data.split("\\0")
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect(),
            ))
        } else {
            Some(RegState::Other(ty.to_string()))
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dword_decodes_from_its_little_endian_bytes() {
        assert_eq!(decode_value(4, &[1, 0, 0, 0]), RegState::Dword(1));
        assert_eq!(
            decode_value(4, &537395200u32.to_le_bytes()),
            RegState::Dword(537395200)
        );
    }

    #[test]
    fn a_short_dword_is_reported_not_guessed() {
        match decode_value(4, &[1, 0]) {
            RegState::Other(t) => assert!(t.contains("REG_DWORD")),
            other => panic!("expected Other, got {other:?}"),
        }
    }

    #[test]
    fn a_string_decodes_with_or_without_its_terminator() {
        let bytes = encode_sz("LanmanNt");
        assert_eq!(decode_sz(&bytes), "LanmanNt");
        let mut unterminated = bytes[..bytes.len() - 2].to_vec();
        assert_eq!(decode_sz(&unterminated), "LanmanNt");
        unterminated.push(0x41);
        assert_eq!(decode_sz(&unterminated), "LanmanNt");
    }

    #[test]
    fn an_empty_multi_string_is_written_as_two_nuls_and_read_from_any_form() {
        assert_eq!(encode_multi_sz(&[]), vec![0, 0, 0, 0]);
        assert!(decode_multi_sz(&[0, 0, 0, 0]).is_empty());
        assert!(decode_multi_sz(&[0, 0]).is_empty());
        assert!(decode_multi_sz(&[]).is_empty());
    }

    #[test]
    fn a_multi_string_round_trips_and_stops_at_its_terminator() {
        assert_eq!(
            decode_multi_sz(&encode_multi_sz(&["netlogon", "b c"])),
            ["netlogon", "b c"]
        );
        let junk: Vec<u8> = "a\0\0junk\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_multi_sz(&junk), ["a"]);
    }

    #[test]
    fn types_this_module_does_not_compare_are_named() {
        assert_eq!(
            decode_value(2, &encode_sz("%SystemRoot%")),
            RegState::Other("REG_EXPAND_SZ".into())
        );
        assert_eq!(
            decode_value(11, &[0; 8]),
            RegState::Other("REG_QWORD".into())
        );
        assert_eq!(
            decode_value(99, &[]),
            RegState::Other("registry type 99".into())
        );
    }

    #[test]
    fn a_read_back_reads_exactly_like_the_table_value() {
        let values = [
            RegValue::Dword(0),
            RegValue::Dword(537395200),
            RegValue::Sz(""),
            RegValue::Sz("O:BAG:BAD:(A;;RC;;;BA)"),
            RegValue::MultiSz(&[]),
            RegValue::MultiSz(&["a", "b"]),
        ];
        for v in values {
            let (k, d) = encode_value(&v);
            assert_eq!(decode_value(k, &d), RegState::from(v), "{v}");
            assert_eq!(RegState::from(v).to_string(), v.to_string());
            assert_ne!(RegState::Absent.to_string(), v.to_string());
        }
    }

    #[test]
    fn the_dword_an_older_run_left_does_not_read_as_an_empty_multi_string() {
        assert_ne!(
            RegState::Dword(0).to_string(),
            RegState::from(RegValue::MultiSz(&[])).to_string()
        );
    }

    fn query(line: &str) -> String {
        format!(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\r\n{line}\r\n\r\n"
        )
    }

    fn read(line: &str, name: &str) -> Option<RegState> {
        parse_reg_query_value(&query(line), name)
    }

    #[test]
    fn reg_query_output_is_parsed_for_every_type() {
        let pipes = "NullSessionPipes";
        assert_eq!(
            read("    NullSessionPipes    REG_MULTI_SZ    ", pipes),
            Some(RegState::MultiSz(vec![]))
        );
        assert_eq!(
            read("    NullSessionPipes    REG_MULTI_SZ", pipes),
            Some(RegState::MultiSz(vec![]))
        );
        assert_eq!(
            read(
                "    NullSessionPipes    REG_MULTI_SZ    netlogon\\0samr\\0lsarpc",
                pipes
            ),
            Some(RegState::MultiSz(vec![
                "netlogon".into(),
                "samr".into(),
                "lsarpc".into()
            ]))
        );
        assert_eq!(
            read(
                "    RestrictRemoteSAM    REG_SZ    O:BAG:BAD:(A;;RC;;;BA)",
                "RestrictRemoteSAM"
            ),
            Some(RegState::Sz("O:BAG:BAD:(A;;RC;;;BA)".into()))
        );
        assert_eq!(
            read("    Comment    REG_SZ    two  spaces", "Comment"),
            Some(RegState::Sz("two  spaces".into()))
        );
        assert_eq!(
            read("    NullSessionPipes    REG_DWORD    0x0", pipes),
            Some(RegState::Dword(0))
        );
        assert_eq!(
            read(
                "    ImagePath    REG_EXPAND_SZ    %SystemRoot%\\x.exe",
                "ImagePath"
            ),
            Some(RegState::Other("REG_EXPAND_SZ".into()))
        );
        assert_eq!(
            read("    NullSessionPipes    REG_MULTI_SZ", "nullsessionpipes"),
            Some(RegState::MultiSz(vec![]))
        );
        assert_eq!(read("    Other    REG_SZ    x", pipes), None);
    }
}
