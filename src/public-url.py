"""Read only explicitly requested public HTTPS text, without proxy or credentials."""
import base64, http.client, io, ipaddress, json, socket, ssl, sys, zlib
from urllib.parse import urlsplit, urljoin, urldefrag

def allowed_ip(value):
    address = ipaddress.ip_address(value)
    if address.version == 6 and address not in ipaddress.IPv6Network("2000::/3"):
        return False
    return address.is_global and not address.is_multicast and not address.is_reserved and not address.is_unspecified and not address.is_loopback and not address.is_link_local and not getattr(address, "ipv4_mapped", None)

def read_body_bounded(stream, encoding, limit, max_compressed_bytes=8*1024*1024):
    enc = (encoding or "").lower().strip()
    if enc in ("", "identity"):
        data = stream.read(limit + 1)
        return data[:limit], len(data) > limit
    if enc not in ("gzip", "deflate"):
        raise ValueError("Unsupported Content-Encoding.")
    compressed_limit = min(max(limit * 4, 65536), max_compressed_bytes)
    if enc == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        seen_chunks = None
    else:
        decompressor = zlib.decompressobj(zlib.MAX_WBITS)
        seen_chunks = []
    out = bytearray()
    compressed_read = 0
    while len(out) <= limit:
        chunk = stream.read(8192)
        if not chunk:
            break
        compressed_read += len(chunk)
        if compressed_read > compressed_limit:
            raise ValueError("Compressed response exceeded size limit.")
        if seen_chunks is not None:
            seen_chunks.append(chunk)
        try:
            piece = decompressor.decompress(chunk, limit + 1 - len(out))
        except zlib.error:
            if seen_chunks is not None:
                # Some servers send raw deflate without zlib header.
                try:
                    alt = zlib.decompressobj(-zlib.MAX_WBITS)
                    out = bytearray()
                    for part in seen_chunks:
                        out.extend(alt.decompress(part, limit + 1 - len(out)))
                        if len(out) > limit:
                            break
                except zlib.error:
                    raise ValueError("Unsupported Content-Encoding.")
                decompressor = alt
                seen_chunks = None
                continue
            raise ValueError("Unsupported Content-Encoding.")
        if seen_chunks is not None and compressed_read >= 2 and piece:
            seen_chunks = None
        out.extend(piece)
        if decompressor.unconsumed_tail and len(out) > limit:
            break
    if len(out) <= limit:
        out.extend(decompressor.flush(limit + 1 - len(out)))
    return bytes(out[:limit]), len(out) > limit

def handle_response(url, response, max_bytes):
    content_type = response.getheader("Content-Type", "").split(";")[0].lower().strip()
    encoding = response.getheader("Content-Encoding", "").lower().strip()
    if content_type.startswith("text/") or content_type in ("application/json", "application/xml", "application/javascript", "application/xhtml+xml") or content_type.endswith(("+json", "+xml")):
        data, truncated = read_body_bounded(response, encoding, max_bytes)
        return {"url": url, "status": response.status, "contentType": content_type, "truncated": truncated, "text": data.decode("utf-8", errors="replace")}
    if content_type == "application/pdf":
        data, truncated = read_body_bounded(response, encoding, 8 * 1024 * 1024)
        if truncated:
            raise ValueError("Remote PDF exceeded size limit.")
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise ValueError("Encrypted PDF refused.")
        parts = []
        used = 0
        text_truncated = False
        for page in reader.pages:
            txt = page.extract_text() or ""
            if used + len(txt) + 1 > max_bytes:
                parts.append(txt[:max(0, max_bytes - used)])
                text_truncated = True
                break
            parts.append(txt)
            used += len(txt) + 1
        return {"url": url, "status": response.status, "contentType": content_type, "totalPages": len(reader.pages), "truncated": text_truncated, "text": "\n".join(parts)}
    if content_type.startswith("image/"):
        data, truncated = read_body_bounded(response, encoding, 8 * 1024 * 1024)
        if truncated:
            raise ValueError("Remote image exceeded size limit.")
        import warnings
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = 30_000_000
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as img:
                orig_w, orig_h = img.size
                if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
                    rgba = img.convert("RGBA")
                    bg = Image.new("RGB", rgba.size, (255, 255, 255))
                    bg.paste(rgba, mask=rgba.split()[-1])
                    rgb = bg
                else:
                    rgb = img.convert("RGB")
                rgb.thumbnail((1200, 1200))
                while True:
                    pw, ph = rgb.size
                    for q in (75, 50, 30):
                        buf = io.BytesIO()
                        rgb.save(buf, format="JPEG", quality=q, optimize=True)
                        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
                        if len(b64) <= 115000:
                            return {"url": url, "status": response.status, "contentType": content_type, "isImage": True, "mimeType": "image/jpeg", "width": orig_w, "height": orig_h, "previewWidth": pw, "previewHeight": ph, "image": b64}
                    if max(rgb.size) <= 256:
                        raise ValueError("Image preview exceeds limit.")
                    rgb.thumbnail((max(256, int(max(rgb.size) * 0.75)),) * 2)
    raise ValueError("Only text, JSON, XML, PDF, and image responses are supported.")

def fetch_once(conn, url, parsed, max_bytes, accept, unrestricted):
    try:
        target=(parsed.path or "/")+("?" + parsed.query if parsed.query else "")
        conn.request("GET",target,headers={"Accept":accept,"Accept-Encoding":"gzip, deflate, identity","User-Agent":"PrivatePC/2"})
        with conn.getresponse() as response:
            if response.status in (301,302,303,307,308):
                location=response.getheader("Location")
                if not location: raise ValueError("Invalid redirect")
                return urldefrag(urljoin(url,location))[0], None
            if unrestricted:
                content_type=response.getheader("Content-Type","").split(";")[0].lower().strip()
                encoding=response.getheader("Content-Encoding","").lower().strip()
                if content_type=="application/pdf" or content_type.startswith("image/"):
                    return None, handle_response(url,response,max_bytes)
                data,truncated=read_body_bounded(response,encoding,max_bytes)
                return None, {"url":url,"status":response.status,"contentType":content_type,"truncated":truncated,"text":data.decode("utf-8",errors="replace")}
            if not (200 <= response.status < 300):
                raise ValueError(f"HTTP {response.status} response.")
            return None, handle_response(url, response, max_bytes)
    finally:
        conn.close()

def read_url(url, max_bytes, unrestricted=False):
    for _ in range(10 if unrestricted else 4):
        parsed=urlsplit(url)
        if unrestricted:
            if parsed.scheme not in ("http","https") or not parsed.hostname:
                raise ValueError("HTTP(S) URL only")
            hostname=parsed.hostname.encode("idna").decode("ascii")
            port=parsed.port or (443 if parsed.scheme=="https" else 80)
            conn=(http.client.HTTPSConnection(hostname,port,timeout=15,context=ssl._create_unverified_context())
                  if parsed.scheme=="https" else http.client.HTTPConnection(hostname,port,timeout=15))
            next_url, result = fetch_once(conn, url, parsed, max_bytes, "*/*", True)
        else:
            if parsed.scheme!="https" or parsed.username or parsed.password or parsed.port not in (None,443) or not parsed.hostname or parsed.fragment:
                raise ValueError("Public HTTPS URL only")
            hostname=parsed.hostname.encode("idna").decode("ascii").rstrip(".")
            if not hostname or hostname.lower()=="localhost" or hostname.lower().endswith((".local",".localhost",".internal",".home",".home.arpa",".test",".lan",".invalid")):
                raise ValueError("Local host refused")
            addresses=socket.getaddrinfo(hostname,443,type=socket.SOCK_STREAM)
            if not addresses or not all(allowed_ip(a[4][0]) for a in addresses):
                raise ValueError("Nonpublic destination refused")
            # Pin checked public IPs (preferring IPv4 on dual-stack hosts) and fall back across up to 4 unique addresses; TLS still authenticates the requested hostname.
            seen_addr = set()
            ordered = []
            for candidate in [a for a in addresses if a[0] == socket.AF_INET] + [a for a in addresses if a[0] != socket.AF_INET]:
                key = (candidate[0], candidate[4][0], candidate[4][1])
                if key in seen_addr:
                    continue
                seen_addr.add(key)
                ordered.append(candidate)
                if len(ordered) >= 4:
                    break
            class PinnedHTTPS(http.client.HTTPSConnection):
                def connect(self):
                    last_err = None
                    for addr in ordered:
                        sock = socket.socket(addr[0], addr[1], addr[2])
                        sock.settimeout(5)
                        try:
                            sock.connect(addr[4])
                            self.sock = self._context.wrap_socket(sock, server_hostname=hostname)
                            self.sock.settimeout(10)
                            return
                        except BaseException as err:
                            sock.close()
                            last_err = err
                    raise last_err if last_err is not None else OSError("Upstream connection failed")
            conn=PinnedHTTPS(hostname,443,timeout=10,context=ssl.create_default_context())
            next_url, result = fetch_once(conn, url, parsed, max_bytes, "text/*, application/json, application/xml, application/pdf, image/*", False)
        if next_url is not None:
            url = next_url
            continue
        return result
    raise ValueError("Redirect limit")
if __name__=="__main__":
    try:
        a=json.load(sys.stdin)
        print(json.dumps(read_url(a["url"],a["bytes"],bool(a.get("unrestricted"))),ensure_ascii=True))
    except ValueError as err:
        msg = str(err).strip()
        allowed_prefixes = (
            "HTTP(S) URL only", "Public HTTPS URL only", "Local host refused", "Nonpublic destination refused",
            "Invalid redirect", "Redirect limit", "Unsupported Content-Encoding.", "Compressed response exceeded size limit.",
            "Only text, JSON, XML, PDF, and image responses are supported.", "Encrypted PDF refused.",
            "Remote PDF exceeded size limit.", "Remote image exceeded size limit.", "Image preview exceeds limit.", "HTTP "
        )
        print(json.dumps({"error": msg if msg.startswith(allowed_prefixes) else "URL unavailable, nonpublic, unsupported content, or timed out."}))
        sys.exit(1)
    except Exception:
        print(json.dumps({"error":"URL unavailable, nonpublic, unsupported content, or timed out."}))
        sys.exit(1)
