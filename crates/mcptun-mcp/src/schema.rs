//! Publish object properties for tool pickers and retain closed action branches for validation.
use serde_json::{Map, Value, json};

pub fn prepare_catalog(
    mut tools: Vec<mcptun_protocol::ToolDefinition>,
) -> std::sync::Arc<[mcptun_protocol::ToolDefinition]> {
    for tool in &mut tools {
        expose_actions(&mut tool.input_schema);
    }
    tools.into()
}

// Factor identical field definitions into the root. A branch still declares every
// allowed property, so additionalProperties:false rejects fields of other actions.
fn expose_actions(schema: &mut Value) {
    if schema.get("properties").is_some() || schema.get("required").is_some() {
        return;
    }
    let Some(branches) = schema.get_mut("oneOf").and_then(Value::as_array_mut) else {
        return;
    };
    if branches.is_empty()
        || branches.iter().any(|b| {
            !b["properties"]["action"]["const"].is_string()
                || b["additionalProperties"] != false
                || !b["required"]
                    .as_array()
                    .is_some_and(|keys| keys.iter().any(|k| k == "action"))
        })
    {
        return;
    }
    let mut fields = Map::new();
    let mut actions = Vec::new();
    let mut signatures = Vec::new();
    for branch in branches.iter() {
        let tag = &branch["properties"]["action"]["const"];
        actions.push(tag.clone());
        let required: Vec<_> = branch["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|k| *k != "action")
            .collect();
        signatures.push(format!(
            "{}({})",
            tag.as_str().unwrap(),
            required.join(", ")
        ));
        for (key, value) in branch["properties"].as_object().unwrap() {
            if key == "action" {
                continue;
            }
            let field = fields.entry(key).or_insert_with(|| value.clone());
            if field != value {
                // Conflicting constraints belong only to the original branches.
                *field = match (field.get("type"), value.get("type")) {
                    (Some(a), Some(b)) if a == b => json!({"type":a}),
                    (Some(Value::Array(types)), Some(b)) if types.contains(b) => {
                        json!({"type":types})
                    }
                    (Some(a), Some(Value::Array(types))) if types.contains(a) => {
                        json!({"type":types})
                    }
                    _ => json!({}),
                };
            }
        }
    }
    for branch in branches {
        for (key, value) in branch["properties"].as_object_mut().unwrap() {
            if fields.get(key) == Some(value) {
                *value = json!({});
            }
        }
    }
    fields.insert(
        "action".into(),
        json!({"type":"string","enum":actions,"description":signatures.join(", ")}),
    );
    schema["type"] = json!("object");
    schema["properties"] = Value::Object(fields);
    schema["required"] = json!(["action"]);
    schema["additionalProperties"] = json!(false);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn action_limits_and_required_fields_survive_publication() {
        let mut schema = json!({"oneOf":[
            {"properties":{"action":{"const":"a"},"limit":{"maximum":1}},"required":["action","limit"],"additionalProperties":false},
            {"properties":{"action":{"const":"b"},"limit":{"maximum":9}},"required":["action"],"additionalProperties":false}
        ]});
        let branches = schema["oneOf"].clone();
        expose_actions(&mut schema);
        assert_eq!(schema["oneOf"], branches);
        assert_eq!(schema["properties"]["limit"], json!({}));
        assert_eq!(schema["properties"]["action"]["enum"], json!(["a", "b"]));
    }
}
