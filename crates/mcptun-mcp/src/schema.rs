//! Flatten discriminated `oneOf` tool schemas into client-compatible objects.
//!
//! Many MCP clients and LLM function-calling compilers strip `oneOf` and
//! per-variant `const` discriminators, discarding both enum constraints and
//! variant-level descriptions. Flattening at the MCP `tools/list` boundary
//! preserves strict discriminated schemas inside `mcptun-engine` while giving
//! every downstream client complete `enum` values and per-action docs.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

/// Cheap read-only check for whether a schema still contains any `oneOf` node
/// that might need flattening.
#[must_use]
pub fn needs_flattening(schema: &Value) -> bool {
    let Value::Object(obj) = schema else {
        return false;
    };
    if obj.contains_key("oneOf") {
        return true;
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object)
        && props.values().any(needs_flattening)
    {
        return true;
    }
    if let Some(items) = obj.get("items")
        && needs_flattening(items)
    {
        return true;
    }
    false
}

/// Recursively flatten discriminated `oneOf` object unions in place.
pub fn flatten_discriminated_schema(schema: &mut Value) {
    let Value::Object(obj) = schema else {
        return;
    };

    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for prop_schema in props.values_mut() {
            flatten_discriminated_schema(prop_schema);
        }
    }
    if let Some(items) = obj.get_mut("items") {
        flatten_discriminated_schema(items);
    }

    let Some(flattened) = obj
        .get("oneOf")
        .and_then(Value::as_array)
        .and_then(|variants| {
            flatten_one_of(variants).or_else(|| flatten_string_const_one_of(variants))
        })
    else {
        return;
    };

    obj.remove("oneOf");
    for (k, v) in flattened {
        if k == "description"
            && let Some(existing) = obj.get("description").and_then(Value::as_str)
            && let Some(added) = v.as_str()
        {
            if !existing.is_empty() && !added.is_empty() && !added.starts_with("Actions:\n") {
                obj.insert(k, json!(format!("{existing}\n{added}")));
            }
            continue;
        }
        obj.insert(k, v);
    }
}

fn flatten_string_const_one_of(variants: &[Value]) -> Option<Map<String, Value>> {
    if variants.is_empty() {
        return None;
    }
    let mut enum_values = Vec::with_capacity(variants.len());
    let mut value_docs = Vec::new();
    for variant in variants {
        let obj = variant.as_object()?;
        if obj.get("type").and_then(Value::as_str) != Some("string") {
            return None;
        }
        let val = obj.get("const")?.as_str()?;
        if let Some(desc) = obj.get("description").and_then(Value::as_str) {
            value_docs.push(format!("- {val}: {}", desc.trim()));
        }
        enum_values.push(Value::String(val.to_owned()));
    }
    let mut out = Map::new();
    out.insert("type".into(), json!("string"));
    out.insert("enum".into(), Value::Array(enum_values));
    if !value_docs.is_empty() {
        out.insert("description".into(), json!(value_docs.join("\n")));
    }
    Some(out)
}

fn find_discriminator(variants: &[Value]) -> Option<String> {
    let first_props = variants.first()?.get("properties")?.as_object()?;
    for (field, field_schema) in first_props {
        if field_schema.get("const").and_then(Value::as_str).is_none() {
            continue;
        }
        let all_const_strings = variants.iter().all(|variant| {
            variant
                .get("properties")
                .and_then(Value::as_object)
                .and_then(|props| props.get(field))
                .and_then(|s| s.get("const"))
                .and_then(Value::as_str)
                .is_some()
        });
        if all_const_strings {
            return Some(field.clone());
        }
    }
    None
}

fn flatten_one_of(variants: &[Value]) -> Option<Map<String, Value>> {
    if variants.is_empty() {
        return None;
    }
    let discriminator = find_discriminator(variants)?;

    let mut enum_values = Vec::with_capacity(variants.len());
    let mut action_docs = Vec::with_capacity(variants.len());
    let mut merged_props: BTreeMap<String, Value> = BTreeMap::new();
    let mut common_required: Option<BTreeSet<String>> = None;
    let mut all_closed = true;

    for variant in variants {
        let obj = variant.as_object()?;
        if obj.get("additionalProperties").and_then(Value::as_bool) != Some(false) {
            all_closed = false;
        }
        let props = obj.get("properties")?.as_object()?;
        let tag_value = props
            .get(&discriminator)?
            .get("const")?
            .as_str()?
            .to_owned();

        let required_fields: BTreeSet<String> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let mut variant_required: Vec<&str> = required_fields
            .iter()
            .filter(|name| name.as_str() != discriminator)
            .map(String::as_str)
            .collect();
        variant_required.sort_unstable();

        let signature = if variant_required.is_empty() {
            tag_value.clone()
        } else {
            format!("{tag_value}({})", variant_required.join(", "))
        };
        if let Some(desc) = obj.get("description").and_then(Value::as_str) {
            action_docs.push(format!("{signature}: {}", desc.trim()));
        } else {
            action_docs.push(signature);
        }

        enum_values.push(Value::String(tag_value));

        common_required = Some(match common_required {
            None => required_fields,
            Some(prev) => prev.intersection(&required_fields).cloned().collect(),
        });

        for (name, prop_schema) in props {
            if name == &discriminator {
                continue;
            }
            merged_props
                .entry(name.clone())
                .or_insert_with(|| prop_schema.clone());
        }
    }

    let mut properties = Map::new();
    properties.insert(
        discriminator.clone(),
        json!({
            "type": "string",
            "enum": enum_values,
            "description": format!("Actions:\n- {}", action_docs.join("\n- ")),
        }),
    );
    for (name, mut prop_schema) in merged_props {
        flatten_discriminated_schema(&mut prop_schema);
        properties.insert(name, prop_schema);
    }

    let mut out = Map::new();
    out.insert("type".into(), json!("object"));
    out.insert("properties".into(), Value::Object(properties));
    if let Some(req) = common_required {
        let mut req_vec: Vec<String> = req.into_iter().collect();
        req_vec.sort();
        if !req_vec.is_empty() {
            out.insert("required".into(), json!(req_vec));
        }
    }
    if all_closed {
        out.insert("additionalProperties".into(), json!(false));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::flatten_discriminated_schema;
    use serde_json::json;

    #[test]
    fn flattens_action_union_and_nested_step_union() {
        let mut schema = json!({
            "description": "Manage jobs.",
            "oneOf": [
                {
                    "type": "object",
                    "description": "Start a step plan.",
                    "required": ["action", "steps"],
                    "additionalProperties": false,
                    "properties": {
                        "action": { "const": "start", "type": "string" },
                        "steps": {
                            "type": "array",
                            "items": {
                                "oneOf": [
                                    {
                                        "type": "object",
                                        "description": "Run a program.",
                                        "required": ["kind", "program"],
                                        "additionalProperties": false,
                                        "properties": {
                                            "kind": { "const": "exec", "type": "string" },
                                            "program": { "type": "string" }
                                        }
                                    },
                                    {
                                        "type": "object",
                                        "description": "Call a tool.",
                                        "required": ["kind", "tool"],
                                        "additionalProperties": false,
                                        "properties": {
                                            "kind": { "const": "tool", "type": "string" },
                                            "tool": { "type": "string" }
                                        }
                                    }
                                ]
                            }
                        }
                    }
                },
                {
                    "type": "object",
                    "description": "List jobs.",
                    "required": ["action"],
                    "additionalProperties": false,
                    "properties": {
                        "action": { "const": "list", "type": "string" },
                        "group": { "type": "string" }
                    }
                }
            ]
        });

        flatten_discriminated_schema(&mut schema);

        assert!(schema.get("oneOf").is_none());
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["description"], "Manage jobs.");
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["start", "list"])
        );
        let action_desc = schema["properties"]["action"]["description"]
            .as_str()
            .unwrap();
        assert!(action_desc.contains("start(steps): Start a step plan."));
        assert!(action_desc.contains("list: List jobs."));

        let step = &schema["properties"]["steps"]["items"];
        assert!(step.get("oneOf").is_none());
        assert_eq!(step["properties"]["kind"]["enum"], json!(["exec", "tool"]));
        assert_eq!(step["required"], json!(["kind"]));
        assert!(step["properties"]["program"].is_object());
        assert!(step["properties"]["tool"].is_object());
    }

    #[test]
    fn flattens_string_const_enum_one_of() {
        let mut schema = json!({
            "type": "object",
            "properties": {
                "action": {
                    "description": "Result mode.",
                    "oneOf": [
                        { "const": "text", "description": "Matching lines.", "type": "string" },
                        { "const": "files", "description": "Matching paths.", "type": "string" },
                        { "const": "count", "description": "Line counts.", "type": "string" }
                    ]
                }
            }
        });

        flatten_discriminated_schema(&mut schema);

        let action = &schema["properties"]["action"];
        assert!(action.get("oneOf").is_none());
        assert_eq!(action["type"], "string");
        assert_eq!(action["enum"], json!(["text", "files", "count"]));
        let desc = action["description"].as_str().unwrap();
        assert!(desc.starts_with("Result mode."));
        assert!(desc.contains("- text: Matching lines."));
        assert!(desc.contains("- count: Line counts."));
    }
}
