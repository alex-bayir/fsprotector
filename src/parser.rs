use crate::security::BinarySid;
use crate::state::{ParsedConfig, ProtectedRule};
use alloc::string::String;
use alloc::vec::Vec;
use picojson::{Event, PullParser, SliceParser};

enum ParseState {
    Root,
    InBypassSids,
    InRulesArray,
    InRuleObject,
    InAllowSids,
    SkipNested(usize),
}

#[inline]
fn extract_str<'a, 'b>(s: picojson::String<'a, 'b>) -> &'a str
where
    'b: 'a,
{
    match s {
        picojson::String::Borrowed(val) | picojson::String::Unescaped(val) => val,
    }
}

pub fn parse_json_config(bytes: &[u8]) -> Option<ParsedConfig> {
    let utf8_string: String;
    let text: &str = if (bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        || (bytes.len() >= 4 && bytes[1] == 0x00 && bytes[3] == 0x00)
    {
        let mut u16_words = Vec::with_capacity(bytes.len() / 2);
        let mut chunks = bytes.chunks_exact(2);
        if let Some(first) = chunks.next() {
            let val = u16::from_le_bytes([first[0], first[1]]);
            if val != 0xFEFF {
                u16_words.push(val);
            }
        }
        for chunk in chunks {
            u16_words.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        utf8_string = String::from_utf16(&u16_words).ok()?;
        &utf8_string
    } else {
        let clean = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            &bytes[3..]
        } else {
            bytes
        };
        core::str::from_utf8(clean).ok()?
    };

    // Обязательный буфер для разворачивания escape-последовательностей (\\, \", и т.д.)
    let mut scratch = [0u8; 2048];
    let mut parser = SliceParser::with_buffer(text, &mut scratch);

    let mut bypass: Vec<BinarySid> = Vec::new();
    let mut rules: Vec<ProtectedRule> = Vec::new();

    let mut state = ParseState::Root;
    let mut current_key = String::new();

    let mut rule_path: Option<String> = None;
    let mut rule_hide = true;
    let mut rule_deny = true;
    let mut rule_allow: Vec<BinarySid> = Vec::new();

    while let Some(event_res) = parser.next() {
        let event = event_res.ok()?;

        match state {
            ParseState::SkipNested(ref mut depth) => match event {
                Event::StartObject | Event::StartArray => *depth += 1,
                Event::EndObject | Event::EndArray => {
                    *depth -= 1;
                    if *depth == 0 {
                        state = ParseState::Root;
                    }
                }
                _ => {}
            },

            ParseState::Root => match event {
                Event::Key(k) => {
                    current_key = String::from(extract_str(k));
                }
                Event::StartArray => match current_key.as_str() {
                    "bypass" => state = ParseState::InBypassSids,
                    "rules" => state = ParseState::InRulesArray,
                    _ => state = ParseState::SkipNested(1),
                },
                Event::StartObject => {
                    if !current_key.is_empty() {
                        state = ParseState::SkipNested(1);
                    }
                }
                Event::EndObject => break,
                _ => {}
            },

            ParseState::InBypassSids => match event {
                Event::String(s) => {
                    if let Some(sid) = BinarySid::from_str(extract_str(s)) {
                        bypass.push(sid);
                    }
                }
                Event::EndArray => {
                    current_key.clear();
                    state = ParseState::Root;
                }
                _ => {}
            },

            ParseState::InRulesArray => match event {
                Event::StartObject => {
                    rule_path = None;
                    rule_hide = true;
                    rule_deny = true;
                    rule_allow.clear();
                    current_key.clear();
                    state = ParseState::InRuleObject;
                }
                Event::EndArray => {
                    current_key.clear();
                    state = ParseState::Root;
                }
                _ => {}
            },

            ParseState::InRuleObject => match event {
                Event::Key(k) => {
                    current_key = String::from(extract_str(k));
                }
                Event::String(s) => {
                    if current_key == "path" {
                        rule_path = Some(String::from(extract_str(s)));
                    }
                }
                Event::Bool(b) => match current_key.as_str() {
                    "hide" => rule_hide = b,
                    "deny" => rule_deny = b,
                    _ => {}
                },
                Event::StartArray => {
                    if current_key == "allow" {
                        state = ParseState::InAllowSids;
                    }
                }
                Event::EndObject => {
                    if let Some(p) = rule_path.take() {
                        let sids = core::mem::take(&mut rule_allow);
                        if let Some(rule) = ProtectedRule::new(&p, rule_hide, rule_deny, sids) {
                            rules.push(rule);
                        }
                    }
                    state = ParseState::InRulesArray;
                }
                _ => {}
            },

            ParseState::InAllowSids => match event {
                Event::String(s) => {
                    if let Some(sid) = BinarySid::from_str(extract_str(s)) {
                        rule_allow.push(sid);
                    }
                }
                Event::EndArray => {
                    current_key.clear();
                    state = ParseState::InRuleObject;
                }
                _ => {}
            },
        }
    }

    Some(ParsedConfig { bypass, rules })
}
