"""Bounded document conversion worker. Inputs and outputs use stdin/stdout only."""
import base64, io, json, re, sys, zipfile
from xml.sax.saxutils import escape
from pathlib import PurePosixPath

def checked_zip(data):
    z = zipfile.ZipFile(io.BytesIO(data))
    entries = z.infolist()
    if len(entries) > 2000 or sum(x.file_size for x in entries) > 64 * 1024 * 1024:
        raise ValueError("Expanded archive exceeds limits")
    if any(x.flag_bits & 1 or PurePosixPath(x.filename).is_absolute() or ".." in PurePosixPath(x.filename).parts for x in entries):
        raise ValueError("Invalid archive")
    if len(set(x.filename for x in entries)) != len(entries):
        raise ValueError("Duplicate archive entries")
    return z

def preview(image, **extra):
    size = image.size
    image = image.convert("RGB")
    image.thumbnail((1200, 1200))
    for quality in (85, 70, 50, 35, 20):
        out = io.BytesIO()
        image.save(out, "JPEG", quality=quality, optimize=True)
        if out.tell() <= 85000: break
    if out.tell() > 85000: raise ValueError("Image preview exceeds limit")
    return {"width": size[0], "height": size[1], "previewWidth": image.width, "previewHeight": image.height, "image": base64.b64encode(out.getvalue()).decode("ascii"), **extra}

def spreadsheet_range(value, max_col, max_row):
    from openpyxl.utils.cell import range_boundaries
    left, top, right, bottom = range_boundaries(value)
    if None in (left, top, right, bottom) or not (1 <= left <= right <= max_col and 1 <= top <= bottom <= max_row) or (right-left+1)*(bottom-top+1)>10000:
        raise ValueError("Range exceeds limits")
    return left, top, right, bottom

def pdf_markup(text):
    # Only generate a small fixed set of ReportLab tags. Raw HTML, URLs, images
    # and arbitrary attributes are always literal text, never parsed as markup.
    pattern = re.compile(r"(\*\*[^*\n]+\*\*|(?<!\*)\*[^*\n]+\*(?!\*))")
    parts = []
    pos = 0
    for match in pattern.finditer(text):
        parts.append(escape(text[pos:match.start()]))
        value = match.group()
        if value.startswith("**"):
            parts.append("<b>" + escape(value[2:-2]) + "</b>")
        else:
            parts.append("<i>" + escape(value[1:-1]) + "</i>")
        pos = match.end()
    parts.append(escape(text[pos:]))
    return "".join(parts)

def build_pdf(text, page_size):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.pagesizes import A4, letter
    styles = getSampleStyleSheet()
    body = ParagraphStyle("DocumentBody", parent=styles["BodyText"], fontSize=11, leading=15, spaceAfter=5)
    item = ParagraphStyle("DocumentList", parent=body, leftIndent=18, firstLineIndent=-12)
    story = []
    for line in text.replace("\f", "\n---page---\n").splitlines():
        if line.strip() == "---page---":
            if story and not isinstance(story[-1], PageBreak):
                story.append(PageBreak())
            continue
        if not line.strip():
            story.append(Spacer(1, 6))
            continue
        heading = re.match(r"^(#{1,3}) +(.+)$", line)
        bullet = re.match(r"^\s*[-*] +(.+)$", line)
        numbered = re.match(r"^\s*(\d{1,4}\.) +(.+)$", line)
        if heading:
            story.append(Paragraph(pdf_markup(heading.group(2)), styles["Heading" + str(len(heading.group(1)))]))
        elif bullet:
            story.append(Paragraph(pdf_markup(bullet.group(1)), item, bulletText="•"))
        elif numbered:
            story.append(Paragraph(pdf_markup(numbered.group(2)), item, bulletText=numbered.group(1)))
        else:
            story.append(Paragraph(pdf_markup(line), body))
    while story and isinstance(story[-1], PageBreak):
        story.pop()
    result = io.BytesIO()
    SimpleDocTemplate(result, pagesize=A4 if page_size == "a4" else letter,
        leftMargin=54, rightMargin=54, topMargin=54, bottomMargin=54).build(story or [Spacer(1, 8)])
    return result

def edit_pdf(src, out, operations, page_size):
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
                raise ValueError("Invalid or duplicate page index")
            if kind == "delete":
                for i in sorted(indexes, reverse=True):
                    del writer.pages[i]
            else:
                degrees = operation["degrees"]
                if degrees not in (90, 180, 270):
                    raise ValueError("Invalid rotation")
                for i in indexes:
                    writer.pages[i].rotate(degrees)
        elif kind == "insert":
            index = operation["page_index"]
            if not 0 <= index <= len(writer.pages):
                raise ValueError("Invalid insertion index")
            generated = PdfReader(build_pdf(operation["text"], page_size))
            inserted_documents.append(generated)
            if len(writer.pages) + len(generated.pages) > 10000:
                raise ValueError("Page limit")
            for page in generated.pages:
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
        if op == "render":
            import pypdfium2 as pdfium
            with pdfium.PdfDocument(data) as doc:
                if not 0 <= start < len(doc): raise ValueError("Page out of range")
                page=doc[start]
                try:
                    w, h = page.get_size()
                    if not (0 < w <= 20000 and 0 < h <= 20000): raise ValueError("Invalid page dimensions")
                    bitmap=page.render(scale=min(2.5, 1500/max(w,h)))
                    try: return preview(bitmap.to_pil(), page=start+1, total=len(doc))
                    finally: bitmap.close()
                finally: page.close()
        if op == "read":
            from pypdf import PdfReader
            doc = PdfReader(src)
            if doc.is_encrypted:
                raise ValueError("Encrypted document")
            pages=[]
            text_offset=a.get("text_offset",0)
            text_limit=a.get("text_limit",12000)
            for i in range(start,min(start+count,len(doc.pages))):
                page=doc.pages[i]
                full=page.extract_text() or ""
                end=min(len(full),text_offset+text_limit)
                pages.append({"page":i+1,"text":full[text_offset:end],"textOffset":text_offset,
                    "rotation":page.rotation,"widthPoints":float(page.mediabox.width),"heightPoints":float(page.mediabox.height),
                    "noExtractableText":not bool(full.strip()),
                    "totalCharacters":len(full),"nextTextOffset":end if end<len(full) else None})
            return {"total":len(doc.pages),"offset":start,"pages":pages,
                "next":start+len(pages) if start+len(pages)<len(doc.pages) else None}
        if op == "create":
            out = build_pdf(a["text"], a.get("page_size", "letter"))
        if op == "edit":
            edit_pdf(src, out, a["page_operations"], a.get("page_size", "letter"))
    elif fmt == "docx":
        from docx import Document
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
                        "totalCharacters":len(full),"style":block.style.name})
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
                if line.startswith("# "): doc.add_heading(line[2:], 1)
                elif line.startswith("## "): doc.add_heading(line[3:], 2)
                else: doc.add_paragraph(line)
            doc.save(out)
        if op == "edit":
            from lxml import etree
            with checked_zip(data) as z:
                part = a.get("part", "word/document.xml")
                if part not in z.namelist() or not (part == "word/document.xml" or __import__("re").fullmatch(r"word/(header|footer)\d+\.xml", part)):
                    raise ValueError("Unsupported document part")
                old, new = a["old"], a["new"]
                xml = z.read(part).decode("utf-8")
                if xml.count(old) != a["expected"]: raise ValueError("Unexpected match count")
                updated = xml.replace(old, new).encode("utf-8")
                parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
                tree = etree.fromstring(updated, parser)
                if tree.getroottree().docinfo.doctype: raise ValueError("DTD refused")
                with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as target:
                    for entry in z.infolist():
                        target.writestr(entry, updated if entry.filename == part else z.read(entry))
        if op == "xml":
            with checked_zip(data) as z:
                part = a.get("part", "word/document.xml")
                if not (part == "word/document.xml" or __import__("re").fullmatch(r"word/(header|footer)\d+\.xml", part)):
                    raise ValueError("Unsupported document part")
                xml = z.read(part).decode("utf-8")
                return {"part": part, "total": len(xml), "text": xml[start:start + count]}
    elif fmt == "xls":
        import xlrd, xlwt
        if op == "read":
            book=xlrd.open_workbook(file_contents=data, on_demand=True)
            try:
                sheet=book.sheet_by_name(a["sheet"]) if a.get("sheet") else book.sheet_by_index(0)
                left, top, right, bottom=spreadsheet_range(a["range"],256,65536)
                return {"sheets":book.sheet_names(), "sheet":sheet.name, "rows":[
                    [sheet.cell_value(y,x) if y<sheet.nrows and x<sheet.ncols and sheet.cell_type(y,x)!=xlrd.XL_CELL_EMPTY else None
                     for x in range(left-1,right)] for y in range(top-1,bottom)],
                    "note":"Legacy XLS values only; formulas and formatting are not returned."}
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
        from openpyxl.utils.cell import range_boundaries
        if op == "create":
            if fmt == "xlsm": raise ValueError("Use XLSX to create a new workbook; macro files are only read or edited.")
            book = Workbook()
            for idx, (name, rows) in enumerate(a["sheets"].items()):
                sheet = book.active if idx == 0 else book.create_sheet()
                sheet.title = name
                for row in rows: sheet.append(row)
            book.save(out)
        elif op in ("read", "edit"):
            book = load_workbook(src, read_only=op == "read", data_only=False, keep_links=op=="edit", keep_vba=fmt=="xlsm")
            sheet = book[a["sheet"]] if a.get("sheet") else book.active
            left, top, right, bottom = spreadsheet_range(a["range"],16384,1048576)
            if op == "read":
                return {"sheets": book.sheetnames, "sheet": sheet.title, "rows": [
                    [str(v) if v is not None and not isinstance(v,(str,int,float,bool)) else v for v in row]
                    for row in sheet.iter_rows(min_row=top,max_row=bottom,min_col=left,max_col=right,values_only=True)]}
            rows = a["rows"]
            if len(rows) != bottom-top+1 or any(len(row) != right-left+1 for row in rows):
                raise ValueError("Range and values must have identical dimensions")
            for y,row in enumerate(rows,top):
                for x,value in enumerate(row,left): sheet.cell(y,x).value = value
            book.save(out)
    elif fmt == "image" and op == "read":
        from PIL import Image, ImageOps
        Image.MAX_IMAGE_PIXELS = 30_000_000
        import warnings
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        with Image.open(src) as original:
            return preview(ImageOps.exif_transpose(original))
    else:
        raise ValueError("Unsupported format")
    if not out.tell(): raise ValueError("Unsupported operation")
    if out.tell() > 64*1024*1024: raise ValueError("Output exceeds limit")
    return {"data":base64.b64encode(out.getvalue()).decode("ascii")}

try:
    request = json.load(sys.stdin)
    print(json.dumps(run(request), ensure_ascii=True, allow_nan=False))
except Exception:
    print(json.dumps({"error":"Document operation failed; check format, range, size, dependencies and encryption."}))
    sys.exit(1)
