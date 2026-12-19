"""Read only explicitly requested public HTTPS text, without proxy or credentials."""
import http.client, ipaddress, json, socket, ssl, sys
from urllib.parse import urlsplit, urljoin

def allowed_ip(value):
    address = ipaddress.ip_address(value)
    return address.is_global and not address.is_multicast and not address.is_reserved and not address.is_unspecified and not address.is_loopback and not address.is_link_local and not getattr(address, "ipv4_mapped", None)

def read_url(url, max_bytes):
    for _ in range(4):
        parsed=urlsplit(url)
        if parsed.scheme!="https" or parsed.username or parsed.password or parsed.port not in (None,443) or not parsed.hostname or parsed.fragment:
            raise ValueError("Public HTTPS URL only")
        hostname=parsed.hostname.encode("idna").decode("ascii")
        if hostname.lower()=="localhost" or hostname.lower().endswith((".local",".localhost",".internal",".home.arpa",".test",".lan",".invalid")):
            raise ValueError("Local host refused")
        addresses=socket.getaddrinfo(hostname,443,type=socket.SOCK_STREAM)
        if not addresses or not all(allowed_ip(a[4][0]) for a in addresses):
            raise ValueError("Nonpublic destination refused")
        # Pin the exact checked IP (preferring IPv4 on dual-stack hosts); TLS still authenticates the requested hostname.
        addr=next((a for a in addresses if a[0]==socket.AF_INET), addresses[0])
        class PinnedHTTPS(http.client.HTTPSConnection):
            def connect(self):
                sock=socket.socket(addr[0],addr[1],addr[2])
                sock.settimeout(10)
                try:
                    sock.connect(addr[4])
                    self.sock=self._context.wrap_socket(sock,server_hostname=hostname)
                except BaseException:
                    sock.close()
                    raise
        conn=PinnedHTTPS(hostname,443,timeout=10,context=ssl.create_default_context())
        try:
            target=(parsed.path or "/")+("?" + parsed.query if parsed.query else "")
            conn.request("GET",target,headers={"Accept":"text/*, application/json, application/xml","Accept-Encoding":"identity","User-Agent":"PrivatePC/2"})
            with conn.getresponse() as response:
                if response.status in (301,302,303,307,308):
                    location=response.getheader("Location")
                    if not location: raise ValueError("Invalid redirect")
                    url=urljoin(url,location)
                    continue
                content_type=response.getheader("Content-Type","").split(";")[0].lower().strip()
                if response.status!=200 or response.getheader("Content-Encoding","identity").lower()!="identity" or not (content_type.startswith("text/") or content_type in ("application/json","application/xml","application/javascript","application/xhtml+xml") or content_type.endswith(("+json","+xml"))):
                    raise ValueError("Only successful uncompressed text responses are supported.")
                data=response.read(max_bytes+1)
                return {"url":url,"status":response.status,"contentType":content_type,"truncated":len(data)>max_bytes,"text":data[:max_bytes].decode("utf-8",errors="replace")}
        finally:
            conn.close()
    raise ValueError("Redirect limit")
if __name__=="__main__":
    try:
        a=json.load(sys.stdin)
        print(json.dumps(read_url(a["url"],a["bytes"]),ensure_ascii=True))
    except ValueError as err:
        allowed = {
            "Public HTTPS URL only", "Local host refused", "Nonpublic destination refused",
            "Invalid redirect", "Only successful uncompressed text responses are supported.",
            "Redirect limit"
        }
        msg = str(err).strip()
        print(json.dumps({"error": msg if msg in allowed else "URL unavailable, nonpublic, unsupported content, or timed out."}))
        sys.exit(1)
    except Exception:
        print(json.dumps({"error":"URL unavailable, nonpublic, unsupported content, or timed out."}))
        sys.exit(1)
