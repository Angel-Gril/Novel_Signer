"""Verify the captured reader feedback form and its visible fields."""

import argparse
import hashlib
import json
from pathlib import Path
from xml.etree import ElementTree


def verify(folder):
    labels = {}
    images = {}
    selected = {}
    pid = None
    previous = 0
    for stage in ("warning", "menu", "more", "more_end", "feedback", "category", "returned", "restored"):
        meta = json.loads((folder / f"{stage}.json").read_bytes())
        xml = (folder / f"{stage}.xml").read_bytes()
        image = (folder / f"{stage}.png").read_bytes()
        if any(hashlib.sha256(raw).hexdigest() != meta[key] for raw, key in
               ((xml, "xml_sha256"), (image, "png_sha256"))):
            raise ValueError(f"capture digest mismatch: {stage}")
        if (meta["activity"] != "com.dragon.read/.reader.ui.ReaderActivity"
                or (pid is not None and meta["pid"] != pid) or not previous < meta["start_ms"] <= meta["end_ms"]):
            raise ValueError(f"reader or capture order changed: {stage}")
        pid, previous = meta["pid"], meta["end_ms"]
        images[stage] = meta["png_sha256"]
        nodes = [n for n in ElementTree.fromstring(xml).iter("node") if n.get("package") == "com.dragon.read"]
        labels[stage] = [n.get(key) for n in nodes for key in ("text", "content-desc") if n.get(key)]
        if stage in ("feedback", "category"):
            item, = [n for n in nodes if n.get("text") == "章节缺失错乱"]
            selected[stage] = item.attrib["selected"]
            entry, = [n for n in nodes if n.get("class") == "android.widget.EditText"]
            if entry.get("text") != "请描述具体原因，我们会尽快处理":
                raise ValueError("description differs from the empty form")
    if ("举报与反馈" not in labels["more_end"] or not {"举报与反馈", "内容质量反馈", "提交"} <= set(labels["feedback"])
            or labels["feedback"] != labels["category"] or selected != {"feedback": "false", "category": "true"}):
        raise ValueError("unexpected form or visible fields after category selection")
    if (images["warning"] != images["restored"] or labels["warning"] != ["当前版本不安全，请到正规应用市场下载"]
            or labels["restored"] != labels["warning"]):
        raise ValueError("reader did not return to its initial warning")
    return labels["category"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(verify(parser.parse_args().folder), ensure_ascii=False))
