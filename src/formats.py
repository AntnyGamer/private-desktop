"""Bounded document conversion worker. Inputs and outputs use stdin/stdout only."""
import base64, io, json, re, sys, zipfile
from xml.sax.saxutils import escape
from pathlib import PurePosixPath

def checked_zip(data, max_entries=2000, max_expanded=128 * 1024 * 1024):
    z = zipfile.ZipFile(io.BytesIO(data))
    entries = z.infolist()
    if len(entries) > max_entries or sum(x.file_size for x in entries) > max_expanded:
        raise ValueError("Expanded archive exceeds limits")
    if any(x.flag_bits & 1 or "\\" in x.filename or PurePosixPath(x.filename).is_absolute() or ".." in PurePosixPath(x.filename).parts for x in entries):
        raise ValueError("Invalid archive")
    if len(set(x.filename for x in entries)) != len(entries):
        raise ValueError("Duplicate archive entries")
    return z

def checked_tar(data, mode="r:*", max_entries=2000, max_expanded=128 * 1024 * 1024):
    import tarfile
    tf = tarfile.open(fileobj=io.BytesIO(data), mode=mode)
    entries = tf.getmembers()
    if len(entries) > max_entries or sum(max(0, x.size) for x in entries) > max_expanded:
        tf.close()
        raise ValueError("Expanded archive exceeds limits")
    seen = set()
    for info in entries:
        if info.issym() or info.islnk() or info.isdev() or info.isfifo():
            tf.close()
            raise ValueError("Archive contains unsupported link or device entry")
        name = PurePosixPath(info.name.replace("\\", "/")).as_posix()
        if name.startswith("/") or ".." in PurePosixPath(name).parts:
            tf.close()
            raise ValueError("Invalid archive")
        if name != "." and name in seen:
            tf.close()
            raise ValueError("Invalid archive")
        seen.add(name)
    return tf

def parse_sheet_and_range(raw_sheet, raw_range, sheet_names):
    """Parse Sheet1!A1:C10, 'My Sheet'!A1, reversed corners, lowercase cols, and 0-based numeric sheet index."""
    sheet_ref = raw_sheet
    cell_range = raw_range
    if isinstance(cell_range, str) and "!" in cell_range:
        idx = cell_range.index("!")
        s_part = cell_range[:idx].strip()
        c_part = cell_range[idx+1:].strip()
        if len(s_part) >= 2 and s_part.startswith("'") and s_part.endswith("'"):
            s_part = s_part[1:-1].replace("''", "'")
        if not sheet_ref and s_part:
            sheet_ref = s_part
        cell_range = c_part or None
    elif isinstance(cell_range, str) and cell_range in sheet_names and not re.fullmatch(r"[A-Za-z]+\d+(?::[A-Za-z]+\d+)?", cell_range):
        sheet_ref = cell_range
        cell_range = None
    if isinstance(sheet_ref, str) and sheet_ref.isdigit():
        idx_num = int(sheet_ref)
        if sheet_ref not in sheet_names and 0 <= idx_num < len(sheet_names):
            sheet_ref = sheet_names[idx_num]
    return sheet_ref, cell_range

def spreadsheet_range(value, max_col, max_row, default_end=None):
    from openpyxl.utils.cell import column_index_from_string
    if not value:
        if default_end:
            return 1, 1, default_end[0], default_end[1]
        raise ValueError("Invalid cell range.")
    m = re.fullmatch(r"\s*\$?([A-Za-z]+)\$?(\d+)(?::\$?([A-Za-z]+)\$?(\d+))?\s*", str(value))
    if not m:
        raise ValueError("Invalid cell range. Use forms like A1, A1:C10, or Sheet1!A1:C10.")
    c1, r1 = column_index_from_string(m.group(1).upper()), int(m.group(2))
    if m.group(3) and m.group(4):
        c2, r2 = column_index_from_string(m.group(3).upper()), int(m.group(4))
        left, right = min(c1, c2), max(c1, c2)
        top, bottom = min(r1, r2), max(r1, r2)
    elif default_end is not None:
        left, top = c1, r1
        right, bottom = max(c1, default_end[0]), max(r1, default_end[1])
    else:
        left, right, top, bottom = c1, c1, r1, r1
    if not (1 <= left <= right <= max_col and 1 <= top <= bottom <= max_row) or (right - left + 1) * (bottom - top + 1) > 10000:
        raise ValueError("Invalid cell range or range exceeds sheet or 10,000-cell limits.")
    return left, top, right, bottom

def slice_spreadsheet_rows(left, top, right, bottom, row_offset, row_limit):
    if row_offset is not None:
        top = max(top, bottom + row_offset + 1) if row_offset < 0 else top + row_offset
    if row_limit is not None and row_limit > 0:
        bottom = min(bottom, top + row_limit - 1)
    return left, top, right, bottom

def compile_search_queries(a):
    queries = [q for q in a.get("queries", []) if q]
    flags = 0 if a.get("case_sensitive") else re.IGNORECASE
    use_regex = bool(a.get("regex"))
    return [re.compile(q if use_regex else re.escape(q), flags) for q in queries], min(200, int(a.get("max_results", 50)))

def iter_archive_entries(items):
    if not 1 <= len(items) <= 1000:
        raise ValueError("Archive creation supports 1 to 1000 entries.")
    total = 0
    seen = set()
    for item in items:
        name = item.get("arcname", "")
        if not name or "\\" in name or PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts or name in seen:
            raise ValueError("Invalid or duplicate archive entry name.")
        seen.add(name)
        blob = base64.b64decode(item["data"], validate=True)
        total += len(blob)
        if total > 128 * 1024 * 1024:
            raise ValueError("Archive content exceeds size limit.")
        yield name, blob

def pretty_print_xml(xml_text):
    parts = re.split(r"(?<=>)(?=<)", xml_text)
    lines = []
    depth = 0
    for part in parts:
        trimmed = part.strip()
        if not trimmed:
            continue
        is_closing = trimmed.startswith("</")
        is_self = trimmed.endswith("/>")
        is_pi = trimmed.startswith("<?") or trimmed.startswith("<!")
        is_inline = (not is_closing) and (not is_self) and ("</" in trimmed)
        if is_closing:
            depth = max(0, depth - 1)
        lines.append(("  " * depth) + trimmed)
        if (not is_closing) and (not is_self) and (not is_inline) and (not is_pi):
            depth += 1
    return "\n".join(lines)

def compact_xml(pretty_xml):
    # Remove only indentation newlines inserted between XML tags; keep text nodes intact.
    return re.sub(r">\n *(?=<)", ">", pretty_xml)

def docx_outline_text(z):
    import xml.etree.ElementTree as ET
    if "word/document.xml" not in z.namelist():
        raise ValueError("Invalid DOCX: missing word/document.xml")
    raw = z.read("word/document.xml").decode("utf-8")
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    root = ET.fromstring(raw)
    body = root.find("w:body", ns)
    lines = []
    p_count = t_count = img_count = word_count = 0
    if body is not None:
        for idx, child in enumerate(list(body)):
            tag = child.tag.split("}")[-1]
            if tag == "p":
                p_count += 1
                style_el = child.find("w:pPr/w:pStyle", ns)
                style = style_el.attrib.get("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}val", "") if style_el is not None else ""
                text = "".join(t.text or "" for t in child.findall(".//w:t", ns)).strip()
                word_count += len(text.split())
                has_img = child.find(".//w:drawing", ns) is not None
                if has_img:
                    img_count += 1
                prefix = f"[{idx}] p" + (f" ({style})" if style else "") + (" [+image]" if has_img else "")
                lines.append(f"{prefix}: {text[:200]}" + ("…" if len(text) > 200 else "") if text else f"{prefix}: (empty)")
            elif tag == "tbl":
                t_count += 1
                rows = child.findall("w:tr", ns)
                lines.append(f"[{idx}] table ({len(rows)} rows)")
                for r_idx, row in enumerate(rows[:10]):
                    cells = ["".join(t.text or "" for t in tc.findall(".//w:t", ns)).strip()[:50] for tc in row.findall("w:tc", ns)]
                    lines.append(f"  row {r_idx}: [" + " | ".join(cells) + "]")
                if len(rows) > 10:
                    lines.append(f"  … ({len(rows) - 10} more rows)")
            elif tag != "sectPr":
                lines.append(f"[{idx}] {tag}")
    hf = []
    for name in sorted(z.namelist()):
        if re.fullmatch(r"word/(header|footer)\d+\.xml", name):
            try:
                hf_root = ET.fromstring(z.read(name).decode("utf-8"))
                txt = "".join(t.text or "" for t in hf_root.findall(".//w:t", ns)).strip()
                hf.append(f"{name}: {txt[:100]}" if txt else f"{name}: (empty)")
            except Exception:
                hf.append(f"{name}: (unreadable)")
    return {
        "paragraphCount": p_count,
        "tableCount": t_count,
        "imageCount": img_count,
        "wordCount": word_count,
        "headersFooters": hf,
        "outline": "\n".join(lines[:300]),
        "truncated": len(lines) > 300,
    }

def preview(image, preview_format="jpeg", max_dimension=1200, **extra):
    from PIL import Image
    size = image.size
    image = image.convert("RGBA") if "A" in image.getbands() or "transparency" in image.info else image.convert("RGB")
    image.thumbnail((max_dimension, max_dimension))
    # The MCP image payload remains bounded. Prefer lossless PNG when requested
    # or when it fits; explicit PNG requests may downsample instead of using JPEG.
    if preview_format in ("png", "auto"):
        png = image.copy()
        while True:
            out = io.BytesIO()
            png.save(out, "PNG", optimize=True)
            if out.tell() <= 85000:
                return {"width": size[0], "height": size[1], "previewWidth": png.width,
                        "previewHeight": png.height, "mimeType": "image/png",
                        "image": base64.b64encode(out.getvalue()).decode("ascii"), **extra}
            if preview_format == "auto" or max(png.size) <= 256:
                break
            png.thumbnail((max(256, int(max(png.size) * .75)),) * 2)
        if preview_format == "png":
            raise ValueError("Lossless image preview exceeds limit")
    if image.mode == "RGBA":
        canvas = Image.new("RGB", image.size, "white")
        canvas.paste(image, mask=image.getchannel("A"))
        image = canvas
    while True:
        for quality in (85, 70, 50, 35, 20):
            out = io.BytesIO()
            image.save(out, "JPEG", quality=quality, optimize=True)
            if out.tell() <= 85000:
                return {"width": size[0], "height": size[1], "previewWidth": image.width,
                        "previewHeight": image.height, "mimeType": "image/jpeg",
                        "image": base64.b64encode(out.getvalue()).decode("ascii"), **extra}
        if max(image.size) <= 256: raise ValueError("Image preview exceeds limit")
        image.thumbnail((max(256, int(max(image.size) * .75)),) * 2)

def pdf_markup(text):
    # Only generate a small fixed set of ReportLab tags. Raw HTML, URLs, images
    # and arbitrary attributes are always literal text, never parsed as markup.
    pattern = re.compile(r"(`[^`\n]+`|\*\*\*[^*\n]+\*\*\*|\*\*[^*\n]+\*\*|(?<!\*)\*[^*\n]+\*(?!\*))")
    parts = []
    pos = 0
    for match in pattern.finditer(text):
        parts.append(escape(text[pos:match.start()]))
        value = match.group()
        if value.startswith("`"):
            parts.append('<font name="Courier">' + escape(value[1:-1]) + "</font>")
        elif value.startswith("***"):
            parts.append("<b><i>" + escape(value[3:-3]) + "</i></b>")
        elif value.startswith("**"):
            parts.append("<b>" + escape(value[2:-2]) + "</b>")
        else:
            parts.append("<i>" + escape(value[1:-1]) + "</i>")
        pos = match.end()
    parts.append(escape(text[pos:]))
    return "".join(parts)

def build_pdf(text, page_size, options=None):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Preformatted, Spacer, PageBreak, Table, TableStyle, HRFlowable
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.pagesizes import A4, legal, letter, landscape
    from reportlab.lib import colors
    options = options or {}
    dimensions = {"letter": letter, "a4": A4, "legal": legal}[page_size]
    if options.get("landscape"): dimensions = landscape(dimensions)
    margin = options.get("margin_points", 54)
    font_size = options.get("font_size", 11)
    styles = getSampleStyleSheet()
    body = ParagraphStyle("DocumentBody", parent=styles["BodyText"], fontSize=font_size, leading=font_size+4, spaceAfter=5)
    subhead = ParagraphStyle("DocumentSubhead", parent=body, fontName="Helvetica-Bold", spaceBefore=6, spaceAfter=3)
    quote = ParagraphStyle("DocumentQuote", parent=body, leftIndent=16, textColor=colors.HexColor("#475569"))
    code_style = ParagraphStyle("DocumentCode", fontName="Courier", fontSize=max(7, font_size-1.5), leading=max(9, font_size+1.5), backColor=colors.HexColor("#f1f5f9"), spaceBefore=4, spaceAfter=6, leftIndent=6, rightIndent=6)
    table_text = ParagraphStyle("DocumentTable", parent=body, fontSize=max(8, font_size-1), leading=font_size+3, spaceAfter=0)
    item = ParagraphStyle("DocumentList", parent=body, leftIndent=18, firstLineIndent=-12)
    story = []
    lines = text.replace("\f", "\n---page---\n").splitlines()
    def row(line):
        raw = line.strip()
        if raw.startswith("|"): raw = raw[1:]
        if raw.endswith("|") and not raw.endswith("\\|"): raw = raw[:-1]
        return [cell.replace("\\|", "|").strip() for cell in re.split(r"(?<!\\)\|", raw)]
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if line.strip().startswith("```"):
            code_lines = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < len(lines): i += 1
            if code_lines:
                max_cols = max(40, int((dimensions[0]-2*margin-12)/(max(7, font_size-1.5)*0.6)))
                story.append(Preformatted("\n".join(code_lines), code_style, maxLineLength=max_cols))
            continue
        if "|" in line and i < len(lines) and "|" in lines[i]:
            headers, separator = row(line), row(lines[i])
            if 2 <= len(headers) <= 12 and len(headers) == len(separator) and all(re.fullmatch(r":?-{3,}:?", v) for v in separator):
                i += 1
                rows = [headers]
                while i < len(lines) and "|" in lines[i] and len(row(lines[i])) == len(headers) and len(rows) < 1000:
                    rows.append(row(lines[i]))
                    i += 1
                content = [[Paragraph(pdf_markup(cell), table_text) for cell in values] for values in rows]
                table = Table(content, colWidths=[(dimensions[0]-2*margin-12)/len(headers)]*len(headers),
                              repeatRows=1, hAlign="LEFT", splitByRow=1)
                table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e5e7eb")),
                    ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#f8fafc")]),
                    ("GRID",(0,0),(-1,-1),0.35,colors.HexColor("#d1d5db")),
                    ("VALIGN",(0,0),(-1,-1),"TOP"),("TOPPADDING",(0,0),(-1,-1),5),
                    ("BOTTOMPADDING",(0,0),(-1,-1),5)]))
                story.extend([table, Spacer(1, 8)])
                continue
        if line.strip() == "---page---":
            if story and not isinstance(story[-1], PageBreak):
                story.append(PageBreak())
            continue
        if re.fullmatch(r"\s*([-*_])(?:\s*\1){2,}\s*",line):
            story.append(HRFlowable(width="100%", thickness=.5, color=colors.HexColor("#94a3b8"), spaceBefore=6, spaceAfter=6))
            continue
        if not line.strip():
            story.append(Spacer(1, 6))
            continue
        heading = re.match(r"^(#{1,6}) +(.+)$", line)
        bullet = re.match(r"^\s*[-*] +(.+)$", line)
        numbered = re.match(r"^\s*(\d{1,4}\.) +(.+)$", line)
        quoted = re.match(r"^\s*>\s?(.+)$", line)
        if heading:
            level = len(heading.group(1))
            style = styles["Heading" + str(level)] if level <= 3 else subhead
            story.append(Paragraph(pdf_markup(heading.group(2)), style))
        elif bullet:
            story.append(Paragraph(pdf_markup(bullet.group(1)), item, bulletText="•"))
        elif numbered:
            story.append(Paragraph(pdf_markup(numbered.group(2)), item, bulletText=numbered.group(1)))
        elif quoted:
            story.append(Paragraph(pdf_markup(quoted.group(1)), quote))
        else:
            story.append(Paragraph(pdf_markup(line), body))
    while story and isinstance(story[-1], PageBreak):
        story.pop()
    result = io.BytesIO()
    def footer(canvas, doc):
        if options.get("page_numbers"):
            canvas.saveState()
            canvas.setFont("Helvetica", 9)
            canvas.setFillColor(colors.HexColor("#475569"))
            canvas.drawRightString(dimensions[0]-margin, max(10, margin/2), str(doc.page))
            canvas.restoreState()
    SimpleDocTemplate(result, pagesize=dimensions, title=options.get("title") or "",
        leftMargin=margin, rightMargin=margin, topMargin=margin, bottomMargin=margin).build(
            story or [Spacer(1, 8)], onFirstPage=footer, onLaterPages=footer)
    return result

def edit_pdf(src, out, operations, page_size, options=None):
    from pypdf import PdfReader, PdfWriter
    original = PdfReader(src)
    if original.is_encrypted:
        raise ValueError("Encrypted document")
    writer = PdfWriter(clone_from=original)
    if len(writer.pages) > 10000 or not 1 <= len(operations) <= 20:
        raise ValueError("Page operation limit")
    if sum(len(o.get("text", "")) for o in operations) > 40000:
        raise ValueError("Inserted text exceeds limit")
    # All indices are relative to the current page sequence. Validation and
    # editing occur in memory; the parent commits only a complete result.
    inserted_documents = []
    for operation in operations:
        kind = operation["type"]
        if kind in ("delete", "rotate"):
            indexes = operation["page_indexes"]
            if len(set(indexes)) != len(indexes) or not all(0 <= i < len(writer.pages) for i in indexes):
                raise ValueError(f"Invalid or duplicate page index (document has {len(writer.pages)} pages).")
            if kind == "delete":
                for i in sorted(indexes, reverse=True):
                    del writer.pages[i]
            else:
                degrees = operation["degrees"]
                if degrees not in (90, 180, 270):
                    raise ValueError("Invalid rotation")
                for i in indexes:
                    writer.pages[i].rotate(degrees)
        elif kind in ("insert", "insert_pdf"):
            index = operation["page_index"]
            if not 0 <= index <= len(writer.pages):
                raise ValueError(f"Invalid insertion index {index} (document has {len(writer.pages)} pages).")
            generated = PdfReader(build_pdf(operation["text"], page_size, options)) if kind == "insert" else PdfReader(
                io.BytesIO(base64.b64decode(operation["source_data"], validate=True)))
            if generated.is_encrypted:
                raise ValueError("Encrypted source document")
            selected = operation.get("source_pages")
            if selected is not None and (not selected or not all(0 <= p < len(generated.pages) for p in selected)):
                raise ValueError(f"Invalid source page index (source has {len(generated.pages)} pages).")
            pages = [generated.pages[p] for p in selected] if selected is not None else generated.pages
            inserted_documents.append(generated)
            if len(writer.pages) + len(pages) > 10000:
                raise ValueError("Page limit")
            for page in pages:
                writer.insert_page(page, index=index)
                index += 1
        else:
            raise ValueError("Unsupported page operation")
    if not len(writer.pages):
        raise ValueError("A PDF must have at least one page")
    writer.write(out)

def run(a):
    op, fmt = a["op"], a["format"]
    data = base64.b64decode(a.get("data", ""), validate=True)
    src, out = io.BytesIO(data), io.BytesIO()
    start, count = a.get("offset", 0), a.get("limit", 30)
    if fmt in ("docx", "xlsx", "xlsm") and op != "create":
        checked_zip(data).close()
    if fmt == "pdf":
        if op == "info":
            from pypdf import PdfReader
            doc = PdfReader(src)
            if doc.is_encrypted:
                return {"encrypted": True}
            meta = doc.metadata or {}
            return {
                "totalPages": len(doc.pages),
                "title": str(meta.title) if getattr(meta, "title", None) else None,
                "author": str(meta.author) if getattr(meta, "author", None) else None,
            }
        if op == "search":
            from pypdf import PdfReader
            doc = PdfReader(src)
            if doc.is_encrypted:
                return {"matches": [], "truncated": False, "encrypted": True}
            compiled, max_results = compile_search_queries(a)
            hits = []
            for i, page in enumerate(doc.pages):
                text = page.extract_text() or ""
                for line_idx, line in enumerate(text.splitlines(), 1):
                    if line and any(rx.search(line) for rx in compiled):
                        hits.append({"page": i + 1, "line": line_idx, "text": line[:350]})
                        if len(hits) >= max_results:
                            return {"matches": hits, "truncated": True}
            return {"matches": hits, "truncated": False}
        if op == "render":
            import pypdfium2 as pdfium
            with pdfium.PdfDocument(data) as doc:
                if not 0 <= start < len(doc): raise ValueError(f"Page {start} out of range (document has {len(doc)} pages).")
                page=doc[start]
                try:
                    w, h = page.get_size()
                    if not (0 < w <= 20000 and 0 < h <= 20000): raise ValueError("Invalid page dimensions")
                    max_dim = min(2400, max(256, int(a.get("max_dimension", 1200))))
                    bitmap=page.render(scale=min(2.5, max(1500, max_dim)/max(w,h)))
                    try: return preview(bitmap.to_pil(), preview_format=a.get("preview_format", "jpeg"), max_dimension=max_dim, page=start+1, total=len(doc))
                    finally: bitmap.close()
                finally: page.close()
        if op == "read":
            from pypdf import PdfReader
            doc = PdfReader(src)
            if doc.is_encrypted:
                raise ValueError("Encrypted document")
            meta = doc.metadata or {}
            pages=[]
            text_offset=a.get("text_offset",0)
            text_limit=a.get("text_limit",12000)
            for i in range(start,min(start+count,len(doc.pages))):
                page=doc.pages[i]
                full=page.extract_text() or ""
                end=min(len(full),text_offset+text_limit)
                img_count=0
                try: img_count=len(page.images)
                except Exception: pass
                pages.append({"page":i+1,"text":full[text_offset:end],"textOffset":text_offset,
                    "rotation":page.rotation,"widthPoints":float(page.mediabox.width),"heightPoints":float(page.mediabox.height),
                    "imageCount":img_count,
                    "noExtractableText":not bool(full.strip()),
                    "totalCharacters":len(full),"nextTextOffset":end if end<len(full) else None})
            return {"total":len(doc.pages),"offset":start,
                "title":str(meta.title) if getattr(meta,"title",None) else None,
                "author":str(meta.author) if getattr(meta,"author",None) else None,
                "pages":pages,
                "next":start+len(pages) if start+len(pages)<len(doc.pages) else None}
        if op == "create":
            out = build_pdf(a["text"], a.get("page_size", "letter"), a.get("options"))
        if op == "edit":
            edit_pdf(src, out, a["page_operations"], a.get("page_size", "letter"), a.get("options"))
    elif fmt == "docx":
        from docx import Document
        if op == "info":
            with checked_zip(data) as z:
                ol = docx_outline_text(z)
                return {k: ol[k] for k in ("paragraphCount", "tableCount", "imageCount", "wordCount")}
        if op == "outline":
            with checked_zip(data) as z:
                return docx_outline_text(z)
        if op == "search":
            import xml.etree.ElementTree as ET
            compiled, max_results = compile_search_queries(a)
            hits = []
            ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
            with checked_zip(data) as z:
                parts = [n for n in sorted(z.namelist()) if n == "word/document.xml" or re.fullmatch(r"word/(header|footer)\d+\.xml", n)]
                for part in parts:
                    root = ET.fromstring(z.read(part).decode("utf-8"))
                    for idx, p_el in enumerate(root.findall(".//w:p", ns)):
                        txt = "".join(t.text or "" for t in p_el.findall(".//w:t", ns))
                        if not txt:
                            continue
                        if any(rx.search(txt) for rx in compiled):
                            hits.append({"part": part, "line": idx + 1, "text": txt[:350]})
                            if len(hits) >= max_results:
                                return {"matches": hits, "truncated": True}
            return {"matches": hits, "truncated": False}
        if op == "read":
            doc = Document(src)
            from docx.text.paragraph import Paragraph as DocParagraph
            from docx.table import Table
            blocks=[]
            total=0
            for block in doc.iter_inner_content():
                index=total
                total+=1
                if index<start or index>=start+count:
                    continue
                if isinstance(block,DocParagraph):
                    full=block.text
                    text_offset=a.get("text_offset",0)
                    text_limit=a.get("text_limit",12000)
                    end=min(len(full),text_offset+text_limit)
                    blocks.append({"type":"paragraph","index":index,"text":full[text_offset:end],
                        "truncated":end<len(full),"textOffset":text_offset,"nextTextOffset":end if end<len(full) else None,
                        "totalCharacters":len(full),"style":block.style.name if block.style else None})
                elif isinstance(block,Table):
                    rows=[]
                    clipped=False
                    row_offset=a.get("table_row_offset",0)
                    row_limit=a.get("table_row_limit",20)
                    col_offset=a.get("table_column_offset",0)
                    col_limit=a.get("table_column_limit",10)
                    text_offset=a.get("text_offset",0)
                    text_limit=a.get("text_limit",12000)
                    all_rows=block.rows
                    total_rows=len(all_rows)
                    total_columns=len(block.columns)
                    selected=all_rows[row_offset:row_offset+row_limit]
                    # Reserve the same bounded character slice for each cell so
                    # a large cell cannot consume later cells' pagination budget.
                    ncols=min(col_limit,max(0,total_columns-col_offset))
                    cell_count=max(1,len(selected)*ncols)
                    take=min(text_limit,2000,max(1,12000//cell_count))
                    for row in selected:
                        cells=[]
                        for cell in row.cells[col_offset:col_offset+col_limit]:
                            text=cell.text
                            cells.append(text[text_offset:text_offset+take])
                            clipped=clipped or len(text)>text_offset+take
                        rows.append(cells)
                    next_row=row_offset+len(rows)
                    next_col=col_offset+ncols
                    blocks.append({"type":"table","index":index,"rows":rows,"totalRows":total_rows,
                        "totalColumns":total_columns,"rowOffset":row_offset,"columnOffset":col_offset,
                        "textOffset":text_offset,"cellTextLimit":take,
                        "nextTextOffset":text_offset+take if clipped else None,
                        "nextRowOffset":next_row if next_row<total_rows else None,
                        "nextColumnOffset":next_col if next_col<total_columns else None,
                        "cellTextTruncated":clipped,"truncated":clipped or next_row<total_rows or next_col<total_columns})
            return {"total":total,"offset":start,"blocks":blocks,
                "next":start+len(blocks) if start+len(blocks)<total else None}
        if op == "create":
            doc = Document()
            for line in a["text"].splitlines():
                heading = re.match(r"^(#{1,6}) +(.+)$", line)
                bullet = re.match(r"^\s*[-*] +(.+)$", line)
                numbered = re.match(r"^\s*\d{1,4}\. +(.+)$", line)
                if heading: doc.add_heading(heading.group(2), len(heading.group(1)))
                elif bullet: doc.add_paragraph(bullet.group(1), style="List Bullet")
                elif numbered: doc.add_paragraph(numbered.group(1), style="List Number")
                else: doc.add_paragraph(line)
            doc.save(out)
        if op == "edit":
            from lxml import etree
            with checked_zip(data) as z:
                requested_part = a.get("part")
                old, new = a["old"], a["new"]
                if requested_part:
                    if requested_part not in z.namelist() or not (requested_part == "word/document.xml" or re.fullmatch(r"word/(header|footer)\d+\.xml", requested_part)):
                        raise ValueError("Unsupported document part")
                    candidates = [requested_part]
                else:
                    # Auto-search document body first, then headers and footers in order.
                    hfs = sorted([n for n in z.namelist() if re.fullmatch(r"word/(header|footer)\d+\.xml", n)],
                                 key=lambda n: (0 if "header" in n else 1, int(re.search(r"(\d+)", n).group(1))))
                    candidates = ["word/document.xml"] + hfs
                chosen_part = None
                chosen_xml = None
                found = 0
                from_pretty = False
                for part in candidates:
                    xml = z.read(part).decode("utf-8")
                    c = xml.count(old)
                    if c > 0:
                        chosen_part, chosen_xml, found, from_pretty = part, xml, c, False
                        break
                    pretty = pretty_print_xml(xml)
                    cp = pretty.count(old)
                    if cp > 0:
                        chosen_part, chosen_xml, found, from_pretty = part, pretty, cp, True
                        break
                if chosen_part is None:
                    raise ValueError("Search text not found in document XML (checked document, headers, and footers). Word may split text across XML runs; inspect with read_docx_xml.")
                if found != a["expected"]:
                    raise ValueError(f"Unexpected XML match count (found {found}, expected {a['expected']}). Word may split text across XML runs; inspect with read_docx_xml.")
                replaced = chosen_xml.replace(old, new)
                updated = (compact_xml(replaced) if from_pretty else replaced).encode("utf-8")
                parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
                tree = etree.fromstring(updated, parser)
                if tree.getroottree().docinfo.doctype: raise ValueError("DTD refused")
                with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as target:
                    for entry in z.infolist():
                        target.writestr(entry, updated if entry.filename == chosen_part else z.read(entry))
        if op == "xml":
            with checked_zip(data) as z:
                part = a.get("part", "word/document.xml")
                if not (part == "word/document.xml" or re.fullmatch(r"word/(header|footer)\d+\.xml", part)):
                    raise ValueError("Unsupported document part")
                xml = z.read(part).decode("utf-8")
                text_out = pretty_print_xml(xml) if a.get("pretty", True) else xml
                return {"part": part, "total": len(text_out), "pretty": bool(a.get("pretty", True)), "text": text_out[start:start + count]}
    elif fmt == "xls":
        import xlrd, xlwt
        if op in ("info", "read", "search"):
            book=xlrd.open_workbook(file_contents=data, on_demand=True)
            try:
                names=book.sheet_names()
                if op == "info":
                    sheets_meta=[]
                    for name in names:
                        sh=book.sheet_by_name(name)
                        sheets_meta.append({"name":name,"rows":sh.nrows,"columns":sh.ncols})
                    return {"sheets":sheets_meta}
                if op == "search":
                    compiled, max_results = compile_search_queries(a)
                    hits=[]
                    from openpyxl.utils.cell import get_column_letter
                    for name in names:
                        sh=book.sheet_by_name(name)
                        for y in range(sh.nrows):
                            for x in range(sh.ncols):
                                v=sh.cell_value(y,x)
                                if v is None or v=="": continue
                                s=str(v)
                                if any(rx.search(s) for rx in compiled):
                                    hits.append({"sheet":name,"cell":f"{get_column_letter(x+1)}{y+1}","line":y+1,"text":s[:350]})
                                    if len(hits)>=max_results:
                                        return {"matches":hits,"truncated":True}
                    return {"matches":hits,"truncated":False}
                sheet_ref, cell_range = parse_sheet_and_range(a.get("sheet"), a.get("range"), names)
                if sheet_ref and sheet_ref not in names:
                    raise ValueError(f"Sheet not found. Available sheets: {', '.join(names[:20])}.")
                sheet=book.sheet_by_name(sheet_ref) if sheet_ref else book.sheet_by_index(0)
                default_end=(max(1,sheet.ncols), max(1,sheet.nrows))
                left, top, right, bottom=spreadsheet_range(cell_range or "A1",256,65536,default_end if not cell_range or ":" not in str(cell_range) else None)
                left, top, right, bottom=slice_spreadsheet_rows(left, top, right, bottom, a.get("row_offset"), a.get("row_limit"))
                def cell_value(y, x):
                    if y>=sheet.nrows or x>=sheet.ncols: return None
                    kind=sheet.cell_type(y,x)
                    if kind==xlrd.XL_CELL_EMPTY: return None
                    val=sheet.cell_value(y,x)
                    if kind==xlrd.XL_CELL_BOOLEAN: return bool(val)
                    if kind==xlrd.XL_CELL_DATE:
                        try:
                            dt=xlrd.xldate_as_datetime(val, book.datemode)
                            return dt.date().isoformat() if (dt.hour,dt.minute,dt.second,dt.microsecond)==(0,0,0,0) else dt.isoformat()
                        except Exception:
                            return val
                    if kind==xlrd.XL_CELL_ERROR: return xlrd.error_text_from_code.get(val, f"#ERR{val}")
                    return val
                rows_out = [[cell_value(y,x) for x in range(left-1,right)] for y in range(top-1,bottom)] if top<=bottom else []
                return {"sheets":names, "sheet":sheet.name, "totalRows":sheet.nrows, "totalColumns":sheet.ncols, "rows":rows_out,
                    "note":"Legacy XLS cached values only; formulas and formatting are not returned."}
            finally: book.release_resources()
        if op == "create":
            book=xlwt.Workbook()
            for name,rows in a["sheets"].items():
                sheet=book.add_sheet(name)
                for y,row in enumerate(rows):
                    for x,value in enumerate(row):
                        if value is not None: sheet.write(y,x,value)
            book.save(out)
    elif fmt in ("xlsx", "xlsm"):
        from openpyxl import Workbook, load_workbook
        if op == "create":
            if fmt == "xlsm": raise ValueError("Use XLSX to create a new workbook; macro files are only read or edited.")
            book = Workbook()
            for idx, (name, rows) in enumerate(a["sheets"].items()):
                sheet = book.active if idx == 0 else book.create_sheet()
                sheet.title = name
                for row in rows: sheet.append(row)
            book.save(out)
        elif op in ("info", "search", "read", "edit"):
            book = load_workbook(src, read_only=op in ("read","info","search"), data_only=bool(op in ("read","search") and a.get("data_only", op=="search")), keep_links=op=="edit", keep_vba=fmt=="xlsm")
            try:
                if op == "info":
                    return {"sheets":[{"name":s.title,"rows":s.max_row or 0,"columns":s.max_column or 0} for s in book.worksheets]}
                if op == "search":
                    compiled, max_results = compile_search_queries(a)
                    hits=[]
                    from openpyxl.utils.cell import get_column_letter
                    for ws in book.worksheets:
                        for y, row in enumerate(ws.iter_rows(values_only=True), 1):
                            for x, val in enumerate(row, 1):
                                if val is None or val == "": continue
                                s = str(val)
                                if any(rx.search(s) for rx in compiled):
                                    hits.append({"sheet":ws.title,"cell":f"{get_column_letter(x)}{y}","line":y,"text":s[:350]})
                                    if len(hits)>=max_results:
                                        return {"matches":hits,"truncated":True}
                    return {"matches":hits,"truncated":False}
                sheet_ref, cell_range = parse_sheet_and_range(a.get("sheet"), a.get("range"), book.sheetnames)
                if op == "edit" and sheet_ref and sheet_ref not in book.sheetnames:
                    sheet = book.create_sheet(title=str(sheet_ref)[:31])
                elif sheet_ref and sheet_ref not in book.sheetnames:
                    raise ValueError(f"Sheet not found. Available sheets: {', '.join(book.sheetnames[:20])}.")
                else:
                    sheet = book[sheet_ref] if sheet_ref else book.active
                if op == "read":
                    max_r = sheet.max_row or 1
                    max_c = sheet.max_column or 1
                    left, top, right, bottom = spreadsheet_range(cell_range or "A1", 16384, 1048576, (max_c, max_r) if not cell_range or ":" not in str(cell_range) else None)
                    left, top, right, bottom = slice_spreadsheet_rows(left, top, right, bottom, a.get("row_offset"), a.get("row_limit"))
                    def fmt_val(v):
                        if v is None or isinstance(v, (str, int, float, bool)):
                            return v
                        if hasattr(v, "isoformat"):
                            return v.isoformat()
                        return str(v)
                    rows_out = [[fmt_val(v) for v in row] for row in sheet.iter_rows(min_row=top,max_row=bottom,min_col=left,max_col=right,values_only=True)] if top<=bottom else []
                    return {"sheets": book.sheetnames, "sheet": sheet.title, "totalRows": sheet.max_row or 0, "totalColumns": sheet.max_column or 0, "rows": rows_out}
                rows = a["rows"]
                if cell_range is None:
                    for row in sheet.iter_rows():
                        for cell in row:
                            cell.value = None
                    for y, row in enumerate(rows, 1):
                        for x, value in enumerate(row, 1):
                            sheet.cell(y, x).value = value
                else:
                    left, top, right, bottom = spreadsheet_range(cell_range, 16384, 1048576)
                    expected_rows, expected_cols = bottom - top + 1, right - left + 1
                    actual_cols = max((len(r) for r in rows), default=0)
                    if len(rows) > expected_rows or actual_cols > expected_cols:
                        raise ValueError(f"Content ({len(rows)}x{actual_cols}) overflows range {cell_range} ({expected_rows}x{expected_cols}). Nothing was written.")
                    for y, row in enumerate(rows, top):
                        for x, value in enumerate(row, left):
                            sheet.cell(y, x).value = value
                book.save(out)
            finally:
                book.close()
    elif fmt in ("zip", "tar", "targz"):
        if fmt == "zip":
            if op == "list":
                with checked_zip(data) as z:
                    entries = z.infolist()
                    page = []
                    for info in entries[start:start + count]:
                        page.append({
                            "name": info.filename,
                            "bytes": info.file_size,
                            "compressedBytes": info.compress_size,
                            "directory": info.is_dir(),
                            "encrypted": bool(info.flag_bits & 1)
                        })
                    return {
                        "totalEntries": len(entries),
                        "totalBytes": sum(x.file_size for x in entries),
                        "offset": start,
                        "entries": page,
                        "next": start + len(page) if start + len(page) < len(entries) else None
                    }
            if op == "create":
                with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
                    for name, blob in iter_archive_entries(a.get("entries") or []):
                        z.writestr(name, blob)
            if op == "extract":
                with checked_zip(data) as z:
                    files = []
                    total = 0
                    for info in z.infolist():
                        if info.is_dir():
                            continue
                        mode = (info.external_attr >> 16) & 0o170000
                        if mode == 0o120000:
                            raise ValueError("Symbolic link entries are refused.")
                        if len(files) >= 1000:
                            raise ValueError("Archive has more than 1000 files.")
                        blob = z.read(info)
                        total += len(blob)
                        if total > 128 * 1024 * 1024:
                            raise ValueError("Expanded archive exceeds extraction limit.")
                        files.append({"name": info.filename, "data": base64.b64encode(blob).decode("ascii")})
                    return {"files": files}
        else:
            import tarfile
            read_mode = "r:gz" if fmt == "targz" else "r:"
            write_mode = "w:gz" if fmt == "targz" else "w:"
            if op == "list":
                with checked_tar(data, read_mode) as tf:
                    entries = tf.getmembers()
                    page = [{
                        "name": info.name.replace("\\", "/"),
                        "bytes": max(0, info.size),
                        "compressedBytes": None,
                        "directory": info.isdir(),
                        "encrypted": False,
                    } for info in entries[start:start + count]]
                    return {
                        "totalEntries": len(entries),
                        "totalBytes": sum(max(0, x.size) for x in entries),
                        "offset": start,
                        "entries": page,
                        "next": start + len(page) if start + len(page) < len(entries) else None,
                    }
            if op == "create":
                with tarfile.open(fileobj=out, mode=write_mode) as tf:
                    for name, blob in iter_archive_entries(a.get("entries") or []):
                        ti = tarfile.TarInfo(name=name)
                        ti.size = len(blob)
                        tf.addfile(ti, io.BytesIO(blob))
            if op == "extract":
                with checked_tar(data, read_mode) as tf:
                    files = []
                    total = 0
                    for info in tf.getmembers():
                        if info.isdir():
                            continue
                        if not info.isfile():
                            raise ValueError("Archive contains unsupported entry.")
                        if len(files) >= 1000:
                            raise ValueError("Archive has more than 1000 files.")
                        stream = tf.extractfile(info)
                        blob = stream.read() if stream else b""
                        total += len(blob)
                        if total > 128 * 1024 * 1024:
                            raise ValueError("Expanded archive exceeds extraction limit.")
                        files.append({"name": info.name.replace("\\", "/"), "data": base64.b64encode(blob).decode("ascii")})
                    return {"files": files}
    elif fmt == "image" and op in ("read", "preview"):
        from PIL import Image, ImageOps
        Image.MAX_IMAGE_PIXELS = 30_000_000
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(src) as original:
                frame = a.get("frame", 0)
                frames = getattr(original, "n_frames", 1)
                if not 0 <= frame < frames:
                    raise ValueError(f"Image frame {frame} out of range (image has {frames} frames).")
                original.seek(frame)
                return preview(ImageOps.exif_transpose(original), preview_format=a.get("preview_format", "jpeg"),
                               max_dimension=a.get("max_dimension", 1200), sourceFormat=original.format,
                               frame=frame, totalFrames=frames)
    else:
        raise ValueError("Unsupported format")
    if not out.tell(): raise ValueError("Unsupported operation")
    if out.tell() > 128*1024*1024: raise ValueError("Output exceeds limit")
    return {"data":base64.b64encode(out.getvalue()).decode("ascii")}

def handle_request(raw):
    try:
        request = json.loads(raw)
        return True, json.dumps(run(request), ensure_ascii=True, allow_nan=False)
    except ValueError as err:
        msg = str(err).strip()[:280]
        safe = msg if msg and all(ord(c) >= 32 for c in msg) and "/" not in msg and "\\" not in msg else "Document operation failed; check format, range, size, dependencies and encryption."
        return False, json.dumps({"error": safe}, ensure_ascii=True)
    except Exception:
        return False, json.dumps({"error": "Document operation failed; check format, range, size, dependencies and encryption."})

if __name__ == "__main__":
    if "--serve" in sys.argv[1:]:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        for line in sys.stdin:
            if not line.strip():
                continue
            _ok, payload = handle_request(line)
            sys.stdout.write(payload + "\n")
            sys.stdout.flush()
    else:
        ok, payload = handle_request(sys.stdin.read())
        print(payload)
        if not ok:
            sys.exit(1)
