"""Validate DEX paths for layout cache reports and the reader preload exception.

Run with Python 3.11+ and androguard 4.1.4 against the measured APK.
"""
import argparse
from hashlib import file_digest
from pathlib import Path
from zipfile import ZipFile


APK_SHA256 = "2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b"
BASE = "Lcom/dragon/read/asyncinflate/"


def method_code(dex, owner, name, descriptor=None):
    methods = [m for m in dex.get_class(owner).get_methods()
               if m.get_name() == name and (descriptor is None or m.get_descriptor() == descriptor)]
    method, = methods
    code = method.get_code()
    start = code.get_off() + 16
    return {start + pc: ins for pc, ins in method.get_instructions_idx()}


def expect(code, offset, mnemonic, operands):
    ins = code[offset]
    if (ins.get_name(), ins.get_output()) != (mnemonic, operands):
        raise ValueError(f"{offset:#x}: {ins.get_name()} {ins.get_output()}")


def branch(code, offset, mnemonic, register, target):
    ins = code[offset]
    if (ins.get_name() != mnemonic or ins.get_operands()[0][1] != register
            or offset + 2 * ins.get_ref_off() != target or target not in code):
        raise ValueError(f"unexpected conditional branch at {offset:#x}")


def check_manager(dex):
    code = method_code(dex, BASE + "z;", "e")
    for offset, mnemonic, register in (
        (0x5a29fa, "if-eqz", 15), (0x5a29fe, "if-eqz", 14), (0x5a2a0a, "if-eqz", 0),
        (0x5a2a12, "if-nez", 0), (0x5a2a1a, "if-nez", 0),
    ):
        branch(code, offset, mnemonic, register, 0x5a2ca4)
    branch(code, 0x5a2a2a, "if-eqz", 0, 0x5a2a32)
    for offset, target in ((0x5a2a2e, 0x5a2ca4), (0x5a2a4a, 0x5a2a50), (0x5a2afe, 0x5a2be0)):
        ins = code[offset]
        if ins.get_name() not in ("goto", "goto/16") or offset + 2 * ins.get_ref_off() != target:
            raise ValueError(f"unexpected jump at {offset:#x}")
    expect(code, 0x5a29dc, "const/16", "v16, 1")
    expect(code, 0x5a2a44, "move-result-object", "v9")
    branch(code, 0x5a2a46, "if-eqz", 9, 0x5a2a4c)
    expect(code, 0x5a2a4c, "const/16", "v16, 0")
    branch(code, 0x5a2a50, "if-eqz", 9, 0x5a2b02)
    expect(code, 0x5a2bb8, "move-result-object", "v7")
    expect(code, 0x5a2c8a, "const/16", "v17, 0")
    expect(code, 0x5a2f20, "const/16", "v16, 0")
    expect(code, 0x5a2f24, "const/16", "v17, 1")
    args = ("v9 ... v17, Lfi2/c;->c(I Landroid/view/View; " + BASE + "e; "
            + BASE + "PreloadViewInfo; J Z Z)V")
    for offset in (0x5a2c9c, 0x5a2f36):
        expect(code, offset, "invoke-interface/range", args)

    callback = method_code(dex, "Lwg2/l;", "c")
    expect(callback, 0x81b822, "move/from16", "v7, v16")
    expect(callback, 0x81b826, "move/from16", "v8, v17")
    runnable = method_code(dex, "Lwg2/j;", "<init>")
    expect(runnable, 0x81b00a, "iput-boolean", "v6, v0, Lwg2/j;->e Z")
    expect(runnable, 0x81b00e, "iput-boolean", "v7, v0, Lwg2/j;->f Z")
    run = method_code(dex, "Lwg2/j;", "run")
    expect(run, 0x81b034, "iget-boolean", "v5, v7, Lwg2/j;->e Z")
    expect(run, 0x81b038, "iget-boolean", "v6, v7, Lwg2/j;->f Z")
    reporter = method_code(dex, "Lwg2/l;", "j")
    for offset, register in ((0x81b2f4, "v9"), (0x81b306, "v10")):
        expect(reporter, offset, "invoke-static", register + ", Ljava/lang/Boolean;->valueOf(Z)Ljava/lang/Boolean;")
    expect(reporter, 0x81b2f0, "const-string", 'v2, "from_cache"')
    expect(reporter, 0x81b302, "const-string", 'v2, "fallback"')
    entry = method_code(dex, BASE + "w;", "d")
    branch(entry, 0x5a1674, "if-eqz", 0, 0x5a1682)
    expect(entry, 0x5a1678, "invoke-static",
           "v10, v8, v9, v11, " + BASE + "w;->f(Landroid/content/Context; I Landroid/view/ViewGroup; Z)Landroid/view/View;")
    print("Verified manager callback flags and direct layout entry")


def check_widget(dex):
    widget = "Lcom/dragon/read/kmp/reader/search/KmpReaderSearchStatusView;"
    code = method_code(dex, widget, "<init>", "(Landroid/content/Context; Landroid/util/AttributeSet; I)V")
    activity = "Lcom/dragon/read/reader/ui/ReaderActivity;"
    expect(code, 0x5e839e, "check-cast", "v8, " + activity)
    expect(code, 0x5e83a2, "iput-object", "v8, v7, " + widget + "->b " + activity)
    print("Verified ReaderActivity cast in the search status view constructor")


def check_resources(apk):
    from androguard.core.axml import ARSCParser, AXMLParser, END_DOCUMENT, START_TAG
    table = ARSCParser(apk.read("resources.arsc"))
    for layout, line, widget in (
        ("ani", 9, "com.dragon.read.reader.ui.ReaderViewLayout"),
        ("arp", 65, "com.dragon.read.kmp.reader.search.KmpReaderSearchStatusView"),
    ):
        rid = table.get_res_id_by_key("com.dragon.read", "layout", layout)
        paths = [path for config, path in table.get_resolved_res_configs(rid) if not config.get_qualifier()]
        default_path, = paths
        xml = AXMLParser(apk.read(default_path))
        while xml.is_valid():
            event = next(xml)
            if event == START_TAG and xml.name == widget and xml.m_lineNumber == line:
                break
            if event == END_DOCUMENT:
                raise ValueError(f"missing {widget} at {layout} line {line}")
        else:
            raise ValueError(f"incomplete binary XML for {layout}")
    print("Verified both XML locations from the exception chain")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    args = parser.parse_args()
    from androguard.core.dex import DEX
    from loguru import logger
    logger.disable("androguard")
    with args.apk.open("rb") as src:
        if file_digest(src, "sha256").hexdigest() != APK_SHA256:
            raise ValueError("APK digest differs from the measured installation")
        with ZipFile(src) as apk:
            check_resources(apk)
            check_manager(DEX(apk.read("classes3.dex")))
            check_widget(DEX(apk.read("classes7.dex")))


if __name__ == "__main__":
    main()
