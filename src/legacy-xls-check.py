"""Conservative preflight for a BIFF8 workbook before native Excel editing."""
import io, struct, sys, olefile
from pathlib import Path

def check(data):
    if len(data)>64*1024*1024: raise ValueError()
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        # Refuse all embedded storage, macros and nonstandard streams.
        allowed={"Workbook","Book","\x05SummaryInformation","\x05DocumentSummaryInformation","\x01CompObj"}
        for path in ole.listdir(streams=True,storages=True):
            if len(path)!=1 or path[0] not in allowed: raise ValueError()
        name="Workbook" if ole.exists("Workbook") else "Book"
        blob=ole.openstream(name).read()
        pos=0
        while pos+4<=len(blob):
            code,size=struct.unpack_from("<HH",blob,pos)
            pos+=4
            if pos+size>len(blob):raise ValueError()
            body=blob[pos:pos+size];pos+=size
            # FILEPASS; Excel4 macro / chart / VBA sheet; external workbook or add-in;
            # external-name definitions; OLE object and query-table records.
            if code in (0x002f,0x0023,0x005d,0x0802,0x01ad): raise ValueError()
            if code==0x0085 and (len(body)<6 or body[5]!=0): raise ValueError()
            if code==0x01ae and (len(body)!=4 or body[2:]!=b"\x01\x04"): raise ValueError()
        if pos!=len(blob) and any(blob[pos:]):raise ValueError()
if __name__=="__main__":
    try:check(Path(sys.argv[1]).read_bytes());print("ok")
    except Exception:sys.exit(1)
