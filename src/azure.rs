//! Document hints for review planning. Never evaluate template or policy expressions.
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::borrow::Cow;
use std::io::Read;
use std::path::Path;

// Prefix reads are separately bounded by stacks::INVENTORY_LIMIT.
const PREFIX: usize = 1024;
const MAX_FILES: usize = 4096;
const MAX_BYTES: u64 = 128 << 20;
const MAX_DOCUMENT: u64 = 1 << 20;

#[derive(Default)]
pub(crate) struct Budget {
    files: usize,
    bytes: u64,
}

fn document_name(name: &str) -> bool {
    [".json", ".jsonc", ".xml"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Priority {
    Named,
    Neighbor,
    Other,
}

pub(crate) fn directory_marker(file: &str) -> bool {
    let name = file.to_ascii_lowercase();
    name == "host.json"
        || name.ends_with(".bicep")
        || name.ends_with(".tf")
        || name.ends_with(".tf.json")
}

pub(crate) fn priority(path: &Path, neighbor: bool) -> Option<Priority> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    if !document_name(&name)
        || path.parent()?.iter().any(|dir| {
            matches!(
                dir.to_string_lossy().to_ascii_lowercase().as_str(),
                "node_modules"
                    | "vendor"
                    | "third_party"
                    | "thirdparty"
                    | "tests"
                    | "__tests__"
                    | "spec"
                    | "specs"
            )
        })
    {
        return None;
    }
    let named = specific(&name)
        || name.ends_with(".parameters.json")
        || name.ends_with(".parameters.jsonc")
        || matches!(name.as_str(), "function.json" | "host.json")
        || name.ends_with(".xml") && name.contains("policy");
    if !named
        && path
            .parent()?
            .iter()
            .any(|d| d.eq_ignore_ascii_case("test"))
    {
        return None;
    }
    Some(if named {
        Priority::Named
    } else if neighbor {
        Priority::Neighbor
    } else {
        Priority::Other
    })
}

fn specific(name: &str) -> bool {
    name.starts_with("azuredeploy") || name.starts_with("maintemplate")
}

// Decode only inventory data. The provider excerpt contract still requires UTF-8.
fn decode(bytes: &[u8], partial: bool) -> Option<Cow<'_, str>> {
    let utf16 = match bytes {
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        _ => {
            let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
            return if partial {
                Some(String::from_utf8_lossy(bytes))
            } else {
                std::str::from_utf8(bytes).ok().map(Cow::Borrowed)
            };
        }
    };
    if !partial && bytes.len() % 2 != 0 {
        return None;
    }
    let words: Vec<_> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(utf16)
        .collect();
    if partial {
        Some(Cow::Owned(String::from_utf16_lossy(&words)))
    } else {
        String::from_utf16(&words).ok().map(Cow::Owned)
    }
}

fn deployment_schema(value: &str) -> bool {
    let schema = value.to_ascii_lowercase();
    let schema = schema.trim_end_matches('#');
    schema
        .strip_prefix("https://")
        .or_else(|| schema.strip_prefix("http://"))
        .is_some_and(|s| s.starts_with("schema.management.azure.com/schemas/"))
        && (schema.ends_with("deploymenttemplate.json")
            || schema.ends_with("deploymentparameters.json"))
}

// A complete top-level schema is decisive even if the prefix ends mid-document.
// Ignore nested schema declarations and strings containing example JSON.
fn schema_hint(bytes: &[u8]) -> Option<bool> {
    struct Schema(Option<bool>);
    impl<'de> Visitor<'de> for &mut Schema {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("template object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                if key == "$schema" {
                    self.0 = Some(deployment_schema(&map.next_value::<String>()?));
                    break;
                }
                map.next_value::<IgnoredAny>()?;
            }
            Ok(())
        }
    }
    let mut hint = Schema(None);
    let _ = serde::Deserializer::deserialize_map(
        &mut serde_json::Deserializer::from_slice(bytes),
        &mut hint,
    );
    hint.0
}

#[derive(PartialEq, Eq)]
enum Hint {
    Ignore,
    Possible,
    Azure,
}

fn hint(name: &str, text: &str, priority: Priority, partial: bool) -> Hint {
    if name.ends_with(".xml") {
        let xml = skip_xml_comments(text);
        if specific(name) || policy_start(xml) {
            return Hint::Azure;
        }
        if partial
            && (xml.is_empty() || xml.starts_with("<policies") || xml.starts_with("<fragment"))
        {
            return Hint::Possible;
        }
        return Hint::Ignore;
    }
    if text.contains("$schema") || text.contains("\\u") {
        let cleaned = uncomment(text.as_bytes(), true);
        if let Some(azure) = schema_hint(&cleaned) {
            return if azure { Hint::Azure } else { Hint::Ignore };
        }
    }
    if specific(name)
        || text.contains("schema.management.azure.com/schemas/")
        || name == "function.json" && text.contains("Trigger") && text.contains("bindings")
    {
        return Hint::Azure;
    }
    let trimmed = text.trim_start();
    if priority != Priority::Other
        || text.contains("$schema")
        || partial && (trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*"))
    {
        Hint::Possible
    } else {
        Hint::Ignore
    }
}

impl Budget {
    pub(crate) fn matches(
        &mut self,
        scope: &crate::policy::Scope,
        path: &Path,
        priority: Priority,
    ) -> Result<bool, &'static str> {
        let name = path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase();
        if !scope.permits(path) {
            return Ok(false);
        }
        let failed = |strong: bool, reason| if strong { Err(reason) } else { Ok(false) };
        // The same scope-checked, no-follow handle supplies prefix and continuation.
        let mut prefix = [0; PREFIX];
        let mut read = || -> std::io::Result<_> {
            let mut file = crate::platform::open_in(scope.root(), path, false)?;
            let size = file.metadata()?.len();
            let n = size.min(PREFIX as u64) as usize;
            file.read_exact(&mut prefix[..n])?;
            Ok((file, size, n))
        };
        let Ok((mut file, size, n)) = read() else {
            return failed(specific(&name), "unreadable");
        };
        let partial = n as u64 != size;
        let head = decode(&prefix[..n], true).unwrap();
        let signal = hint(&name, &head, priority, partial);
        if signal == Hint::Ignore {
            return Ok(false);
        }
        let strong = signal == Hint::Azure;
        if size > MAX_DOCUMENT {
            return failed(strong, "file too large");
        }
        if self.files >= MAX_FILES || size > MAX_BYTES - self.bytes {
            return failed(strong, "limit reached");
        }
        self.files += 1;
        self.bytes += size;
        let mut bytes = Vec::new();
        let contents = if partial {
            bytes.resize(size as usize, 0);
            bytes[..n].copy_from_slice(&prefix[..n]);
            if file.read_exact(&mut bytes[n..]).is_err() {
                return failed(strong, "unreadable");
            }
            &bytes[..]
        } else {
            &prefix[..n]
        };
        let Some(text) = decode(contents, false) else {
            return failed(strong, "unparsable");
        };
        if document(&name, &text) {
            return Ok(true);
        }
        failed(
            strong || partial && hint(&name, &text, priority, false) == Hint::Azure,
            "unparsable",
        )
    }
}

pub(crate) fn source(path: &str, text: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    if name.ends_with(".tf") || name.ends_with(".tf.json") {
        return text.contains("azurerm") || text.contains("azuread");
    }
    name.ends_with(".bicep")
        || name.ends_with(".bicepparam")
        || document_name(name) && document(name, text.trim_start_matches('\u{feff}'))
}

// Keep comments out of strings (including schema URLs and escaped quotes).
fn uncomment(bytes: &[u8], partial: bool) -> Cow<'_, [u8]> {
    let mut out = Cow::Borrowed(bytes);
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => quoted = !quoted,
            b'\\' if quoted => i += 1,
            b'\r' | b'\n' if quoted => out.to_mut()[i] = b' ',
            b'/' if !quoted => {
                let start = i;
                match bytes.get(i + 1) {
                    Some(b'/') => {
                        i += 2;
                        while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
                            i += 1;
                        }
                    }
                    Some(b'*') => {
                        i += 2;
                        if let Some(end) = bytes[i..].windows(2).position(|w| w == b"*/") {
                            i += end + 2;
                        } else if partial {
                            i = bytes.len();
                        } else {
                            break;
                        }
                    }
                    _ => break,
                }
                out.to_mut()[start..i].fill(b' ');
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

#[derive(Deserialize)]
struct Template {
    #[serde(rename = "$schema")]
    schema: String,
    #[serde(default, deserialize_with = "collection")]
    resources: bool,
    #[serde(default, deserialize_with = "collection")]
    parameters: bool,
}

// Check only the outer collection shape. Do not retain nested resource trees.
fn collection<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    struct Collection;
    impl<'de> Visitor<'de> for Collection {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("object or array")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(true)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(true)
        }
    }
    d.deserialize_any(Collection)
}

#[derive(Deserialize)]
struct Function {
    bindings: Vec<Binding>,
}
#[derive(Deserialize)]
struct Binding {
    #[serde(rename = "type")]
    kind: String,
}
#[derive(Deserialize)]
struct Host {
    version: String,
}

fn document(name: &str, text: &str) -> bool {
    if name.ends_with(".xml") {
        let xml = skip_xml_comments(text);
        return policy_start(xml)
            && if xml.starts_with("<fragment") {
                xml.contains("</fragment>")
            } else {
                xml.contains("</policies>")
            };
    }
    let json = uncomment(text.as_bytes(), false);
    if name == "function.json" {
        return serde_json::from_slice::<Function>(&json)
            .is_ok_and(|f| f.bindings.iter().any(|b| b.kind.ends_with("Trigger")));
    }
    if name == "host.json" {
        return serde_json::from_slice::<Host>(&json).is_ok_and(|h| h.version == "2.0");
    }
    let Ok(t) = serde_json::from_slice::<Template>(&json) else {
        return false;
    };
    let schema = t.schema.to_ascii_lowercase();
    let schema = schema.trim_end_matches('#');
    deployment_schema(schema)
        && (t.resources && schema.ends_with("deploymenttemplate.json")
            || t.parameters && schema.ends_with("deploymentparameters.json"))
}

fn skip_xml_comments(mut xml: &str) -> &str {
    xml = xml.trim_start();
    while let Some(end) = if xml.starts_with("<?") {
        Some("?>")
    } else if xml.starts_with("<!--") {
        Some("-->")
    } else {
        None
    } {
        let Some((_, rest)) = xml.split_once(end) else {
            return "";
        };
        xml = rest.trim_start();
    }
    xml
}

fn policy_start(xml: &str) -> bool {
    let Some((root, rest)) = xml.split_once('>') else {
        return false;
    };
    let Some(child) = skip_xml_comments(rest).strip_prefix('<') else {
        return false;
    };
    let Some(end) = child.find(|c: char| c.is_whitespace() || c == '>' || c == '/') else {
        return false;
    };
    match root.trim_end() {
        "<policies" => &child[..end] == "inbound",
        "<fragment" => POLICY_ELEMENTS.contains(&&child[..end]),
        _ => false,
    }
}

// Element names from the API Management policy reference. This identifies the
// document family only, not whether a policy is legal in a particular scope.
const POLICY_ELEMENTS: &[&str] = &[
    "authentication-basic",
    "authentication-certificate",
    "authentication-managed-identity",
    "cache-lookup",
    "cache-lookup-value",
    "cache-remove-value",
    "cache-store",
    "cache-store-value",
    "check-header",
    "choose",
    "cors",
    "cosmosdb-data-source",
    "cross-domain",
    "emit-metric",
    "find-and-replace",
    "forward-request",
    "get-authorization-context",
    "http-data-source",
    "include-fragment",
    "invoke-dapr-binding",
    "ip-filter",
    "json-to-xml",
    "jsonp",
    "limit-concurrency",
    "llm-content-safety",
    "llm-emit-token-metric",
    "llm-semantic-cache-lookup",
    "llm-semantic-cache-store",
    "llm-token-limit",
    "log-to-eventhub",
    "mock-response",
    "proxy",
    "publish-event",
    "publish-to-dapr",
    "quota",
    "quota-by-key",
    "rate-limit",
    "rate-limit-by-key",
    "redirect-content-urls",
    "retry",
    "return-response",
    "rewrite-uri",
    "send-one-way-request",
    "send-request",
    "send-service-bus-message",
    "set-backend-service",
    "set-backend-service-dapr",
    "set-body",
    "set-header",
    "set-method",
    "set-query-parameter",
    "set-status",
    "set-variable",
    "sql-data-source",
    "trace",
    "validate-azure-ad-token",
    "validate-client-certificate",
    "validate-content",
    "validate-graphql-request",
    "validate-headers",
    "validate-jwt",
    "validate-odata-request",
    "validate-parameters",
    "validate-status-code",
    "wait",
    "xml-to-json",
    "xsl-transform",
];
