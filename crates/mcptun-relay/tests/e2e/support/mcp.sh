#!/bin/sh
set -eu
echo "$$" >> starts
round=0
while IFS= read -r request; do
    method=$(printf '%s' "$request" | jq -r '.method')
    id=$(printf '%s' "$request" | jq -r '.id')
    case "$method" in
        initialize) result='{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}' ;;
        notifications/initialized) continue ;;
        tools/list)
            if [ -e changed ]; then tool=new; else tool=echo; fi
            if printf '%s' "$request" | jq -e '.params.cursor == "next"' >/dev/null; then
                result="{\"tools\":[{\"name\":\"$tool\",\"description\":\"round counter\",\"inputSchema\":{\"type\":\"object\"}}]}"
            else
                result='{"tools":[{"name":"hidden","inputSchema":{"type":"object"}}],"nextCursor":"next"}'
            fi
            ;;
        tools/call)
            round=$((round + 1))
            action=$(printf '%s' "$request" | jq -r '.params.arguments.action')
            echo "$action" >> calls
            case "$action" in
                disconnect) exit 0 ;;
                hold) sleep 60 ;;
                media) result='{"content":[{"type":"audio","mimeType":"audio/wav","data":"AQID"}]}' ;;
                fail) result='{"isError":true,"content":[{"type":"text","text":"rejected"}]}' ;;
                *) result="{\"content\":[{\"type\":\"text\",\"text\":\"reply-$round\"}],\"structuredContent\":{\"round\":$round,\"status\":\"external\"}}" ;;
            esac
            ;;
        *) exit 1 ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$result"
done
