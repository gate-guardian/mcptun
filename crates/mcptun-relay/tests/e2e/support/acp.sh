#!/bin/sh
# A local ACP peer. The transcript is the shared workspace side effect.
set -eu
printf '%s\n' "$$" >> launches
printf '%s\n' "$PRIVATE_FIXTURE" >&2
round=0
while IFS= read -r request; do
    method=$(printf '%s' "$request" | jq -r '.method')
    id=$(printf '%s' "$request" | jq -r '.id')
    case "$method" in
        initialize)
            printf '%s' "$request" | jq -e '.params.protocolVersion == 1 and .params.clientCapabilities == {}' >/dev/null
            printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{}}}\n' "$id"
            ;;
        session/new)
            printf '%s' "$request" | jq -e --arg cwd "$PWD" '.params.cwd == $cwd and .params.mcpServers == []' >/dev/null
            printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"private-session"}}\n' "$id"
            ;;
        session/prompt)
            round=$((round + 1))
            text=$(printf '%s' "$request" | jq -er 'select(.params.sessionId == "private-session") | .params.prompt[0].text')
            printf '%s %s\n' "$round" "$text" >> transcript
            printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"other","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"wrong-session"}}}}'
            printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"private-session","update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"private-thought"}}}}'
            printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"private-session","update":{"sessionUpdate":"tool_call","toolCallId":"tool-1","title":"inspect file","status":"in_progress","rawInput":"private-tool-input"}}}'
            printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"private-session","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"round %s tests passed"}}}}\n' "$round"
            case "$text" in
                hold) pending=$id; continue ;;
                disconnect) exit 0 ;;
                permission)
                    printf '%s\n' '{"jsonrpc":"2.0","id":"ask","method":"session/request_permission","params":{"sessionId":"private-session","options":[]}}'
                    IFS= read -r response
                    printf '%s' "$response" | jq -e '.id == "ask" and .result.outcome.outcome == "cancelled"' >/dev/null
                    : > denied
                    ;;
            esac
            printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
            ;;
        session/cancel)
            printf '%s' "$request" | jq -e '.params.sessionId == "private-session" and (has("id") | not)' >/dev/null
            printf '%s\n' "$pending" >> cancellations
            printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"cancelled"}}\n' "$pending"
            ;;
        *) exit 1 ;;
    esac
done
