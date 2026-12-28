"""Đối chiếu cấu hình với chính sách của người phân tích và log đã chuẩn hóa."""
from datetime import datetime
import re

SCOPE = {
    key: dict(name=name, description=desc, inputs=fields.split(), severity="medium",
              limitations=limit, false_positive=fp)
    for key, name, desc, fields, limit, fp in [
        ("R05", "Phạm vi namespace", "Ngoài baseline và có hành động thực thi",
         "namespace filter.event_namespace consumer.type", "Chính sách cục bộ", "Namespace nhà cung cấp"),
        ("R06", "Điều kiện WQL", "Theo dõi thay đổi instance với chu kỳ ngắn",
         "filter.query filter.query_language", "Chỉ nhận cú pháp WQL tĩnh", "Giám sát hiệu năng"),
        ("R07", "Chủ thể tạo", "SID khác nhau hoặc ngoài baseline đã cấp",
         "filter.creator_sid consumer.creator_sid binding.creator_sid creator_account",
         "SID nhóm có thể đại diện nhiều người", "Quản trị ủy quyền"),
        ("R08", "Liên kết và hành động", "Kích hoạt thường xuyên gắn với thực thi",
         "binding filter.query consumer.type", "Không biết ý định", "Tác vụ bảo trì"),
        ("R09", "Đăng ký trong Sysmon", "Log tạo liên kết xác nhận cấu hình đã có dấu hiệu rủi ro",
         "events computer namespace filter.path consumer.path window_start window_end",
         "Không chứng minh thực thi", "Triển khai phần mềm hợp lệ"),
    ]
}


def key(value):
    return (value or "").strip().replace("/", "\\").casefold()


def instant(value):
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.utcoffset() is not None else None
    except ValueError:
        return None


def telemetry(bundle):
    """Chỉ lập chỉ mục khi có cửa sổ thời gian và tham chiếu tường minh."""
    meta = bundle.get("collection_metadata", {}).get("eventlog", {})
    start, end = (instant(meta.get(k)) for k in ("window_start", "window_end"))
    if not start or not end or start >= end:
        return None
    sources = meta.get("sources") or []
    if not any(isinstance(s, dict) and s.get("source") == "sysmon" and s.get("status") in ("ok", "partial")
               for s in sources) and not any(key(e.get("provider")) == "microsoft-windows-sysmon"
                                             for e in bundle.get("events", [])):
        return None
    index = {}
    for e in bundle.get("events", []):
        t = instant(e.get("time_created"))
        if (not t or not start <= t <= end or e.get("event_id") != 21
                or key(e.get("provider")) != "microsoft-windows-sysmon"
                or key(e.get("channel")) != r"microsoft-windows-sysmon\operational"):
            continue
        data = e.get("data", {})
        if any(len(data.get(k, [])) != 1 for k in ("Filter", "Consumer", "Operation")):
            continue
        if key(data["Operation"][0]) != "created":
            continue
        host = key(e.get("computer"))
        paths = [key(data[k][0]).removeprefix(f"\\\\{host}\\") for k in ("Filter", "Consumer")]
        index.setdefault((host, *paths), []).append(e)
    return index


def relationship(f, c, b):
    if not f or not c or not b:
        return "thiếu đối tượng"
    for name, obj in (("filter", f), ("consumer", c)):
        pairs = [(b.get(name + suffix), obj.get(field))
                 for suffix, field in (("_identity", "identity"), ("_path", "path"), ("", "name"))]
        comparable = [(a, v) for a, v in pairs if a and v]
        if not comparable:
            return "thiếu tham chiếu " + name
        # Identity COM ưu tiên hơn cách viết đường dẫn tương đối/tuyệt đối.
        if (key(comparable[0][0]) != key(comparable[0][1])
                or (b.get(name) and obj.get("name") and key(b[name]) != key(obj["name"]))):
            return "mâu thuẫn tham chiếu " + name
    return None


def evaluate_context(sub, results, make, index=None, policy=None):
    policy = policy or {}
    f, c, b = (sub.get(k) or {} for k in ("filter", "consumer", "binding"))
    execute = key(c.get("type")) in {"commandlineeventconsumer", "activescripteventconsumer"}

    def record(rule, match, reason, **values):
        evidence = [{"field": k, "value": str(v), "matched_text": str(v)}
                    for k, v in values.items() if v]
        status = ("matched" if match else "not_matched") if isinstance(match, bool) else match
        results[rule] = make(rule, status, reason, evidence)

    ns, event_ns = key(sub.get("namespace")), key(f.get("event_namespace"))
    unusual = ns not in {key(x) for x in policy.get("storage", [r"root\subscription"])} or (
        event_ns not in {key(x) for x in policy.get("events", [r"root\cimv2", r"root\subscription"])})
    if not ns or not event_ns or not c.get("type"):
        record("R05", "insufficient_data", "Thiếu namespace hoặc loại Consumer.")
    else:
        record("R05", unusual and execute,
               "Ngoài baseline, có Consumer thực thi. Cần kiểm tra phê duyệt." if unusual and execute
               else "Chưa đủ tổ hợp namespace khác thường và Consumer thực thi.",
               namespace=ns, event_namespace=event_ns, consumer=c["type"])

    query = (f.get("query") or "").strip()
    parsed = re.match(r"select\s+\*\s+from\s+(\w+)(?:\s+within\s+(\d+(?:\.\d+)?))?(?=\s|$)", query, re.I)
    fast = timer = False
    if parsed and re.match(r"\s+within\b", query[parsed.end():], re.I):
        parsed = None
    if key(f.get("query_language")) != "wql" or not parsed:
        record("R06", "not_applicable" if query and f.get("query_language") else "insufficient_data",
               "Cần WQL dạng SELECT * FROM lớp sự kiện.")
    else:
        event, interval = parsed.groups()
        fast = (event.lower() in {"__instancemodificationevent", "__instancecreationevent", "__instancedeletionevent"}
                and interval is not None and 0 < float(interval) <= 5)
        target = re.search(r"""\bTargetInstance\s+ISA\s+['"](\w+)['"]""", query, re.I)
        timer = event.lower() == "__timerevent"
        record("R06", fast, "Thăm dò thay đổi instance mỗi 5 giây hoặc nhanh hơn." if fast
               else "Không thuộc nhóm thăm dò nhanh.", query=query, event_class=event,
               target_class=target.group(1) if target else None)

    creators = {k: (v.get("creator_sid"), v.get("creator_account"))
                for k, v in zip(("filter", "consumer", "binding"), (f, c, b))}
    sids = {key(s) for s, _ in creators.values() if s}
    accounts = {key(x) for x in policy.get("creators", [])}
    outside = any(accounts and not accounts.intersection({key(s), key(a)})
                  for s, a in creators.values() if s and (a or all(x.startswith("s-") for x in accounts)))
    if len(sids) > 1 or outside:
        record("R07", True, "CreatorSID khác nhau." if len(sids) > 1 else "Chủ thể ngoài baseline.",
               **creators)
    elif any(not x.startswith("s-") for x in accounts) and any(
            not a and key(s) not in accounts for s, a in creators.values()):
        record("R07", "insufficient_data", "Chưa phân giải đủ tài khoản để so với chính sách.")
    elif all(s for s, _ in creators.values()):
        record("R07", False, "SID nhất quán, chưa thấy vi phạm được xác nhận.", **creators)
    else:
        record("R07", "insufficient_data", "Thiếu CreatorSID của ít nhất một đối tượng.")

    problem = relationship(f, c, b)
    if problem or not query or not c.get("type"):
        record("R08", "insufficient_data", problem or "Thiếu truy vấn hoặc loại Consumer.")
        if problem:
            results["R08"]["unavailable_fields"].append("binding.references")
    elif not parsed or key(f.get("query_language")) != "wql":
        record("R08", results["R06"]["status"], "Không đủ điều kiện phân tích truy vấn kích hoạt.")
    else:
        risky = execute and (fast or timer)
        record("R08", risky, "Timer hoặc thăm dò nhanh liên kết với Consumer thực thi." if risky
               else "Liên kết có thể đối chiếu, chưa thấy tổ hợp kích hoạt rủi ro.",
               query=query, consumer=c["type"], binding=b.get("identity") or b.get("consumer"))

    host = key(sub.get("computer"))
    paths = [key(obj.get("path")).removeprefix(f"\\\\{host}\\") for obj in (f, c)]
    if index is None or problem or not host or not ns or not all(p.startswith(ns + ":") for p in paths):
        record("R09", "insufficient_data", "Cần Sysmon, cửa sổ log, máy và hai đường dẫn có namespace xác định.")
    elif hits := index.get((host, *paths)):
        risk = any(r["status"] == "matched" for r in results.values())
        record("R09", risk, "Sysmon 21 ghi tạo liên kết cùng định danh. Chỉ xác nhận cấu hình.",
               computer=host, filter_path=paths[0], consumer_path=paths[1],
               events=[(e["event_uid"], e["time_created"]) for e in hits])
    else:
        record("R09", False, "Không thấy bản ghi đăng ký phù hợp trong dữ liệu đã nhận.")

