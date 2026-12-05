import asyncio, base64, os, sys
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:48080/mcp"
OUT = sys.argv[2] if len(sys.argv) > 2 else None
TOKEN_FILE = os.path.join(os.environ["LOCALAPPDATA"], "eve-frame-mcp", "token")

async def main():
    tok = open(TOKEN_FILE, encoding="utf-8").read().strip()
    async with httpx.AsyncClient(headers={"Authorization": "Bearer " + tok}, timeout=60) as hc:
        async with streamable_http_client(URL, http_client=hc) as (r, w, _):
            async with ClientSession(r, w) as s:
                init = await s.initialize()
                print("server:", init.serverInfo.name)
                tools = await s.list_tools()
                print("tools:", sorted(t.name for t in tools.tools))
                st = await s.call_tool("status", {})
                print("status:", [c.text for c in st.content if getattr(c, "type", "") == "text"], "isError=", st.isError)
                fr = await s.call_tool("get_latest_frame", {})
                kinds = [(c.type, getattr(c, "mimeType", None)) for c in fr.content]
                print("get_latest_frame:", kinds, "isError=", fr.isError)
                for c in fr.content:
                    if c.type == "text":
                        print("  text:", c.text[:300])
                    if c.type == "image" and OUT:
                        data = base64.b64decode(c.data)
                        with open(OUT, "wb") as f:
                            f.write(data)
                        print("  saved test image:", OUT, len(data), "bytes")
asyncio.run(main())
