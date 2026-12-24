"""Outbound DNS permit and retry acceptance traces."""

CASES = [
    ("negative queries", "QRY-03", {"queries": -1}, [("init", "invalid")]),
    ("negative retries", "RET-02", {"retries": -1}, [("init", "invalid")]),
    ("too many retries", "RET-02", {"retries": 3}, [("init", "invalid")]),
    ("local work without queries", "QRY-03 QRY-05", {"queries": 0}, [
        ("step", "ok"), ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "queries"),
        ("step", "ok"), ("issue TCP example.org 1 192.0.2.1", "queries"),
    ]),
    ("last permit on truncated UDP", "QRY-01 QRY-03 QRY-04 QRY-05", {"queries": 1}, [
        ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("send", "spent"), ("issue TCP example.org 1 192.0.2.1", "queries"),
    ]),
    ("EDNS downgrade then TCP", "QRY-02 QRY-04 RET-03", {"queries": 3, "work": 1}, [
        ("step", "ok"), ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue TCP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue TCP example.org 1 192.0.2.1", "queries"), ("step", "work"),
    ]),
    ("child discards last permit", "QRY-02 QRY-05 RET-04", {"queries": 1}, [
        ("child", "ok"), ("begin", "until 900"),
        ("issue UDP ns.example.org 28 192.0.2.2", "ok"), ("drop", "ok"),
        ("resume", "ok"), ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "queries"),
    ]),
    ("attempt expires after issue", "QRY-01 QRY-02 QRY-05", {"queries": 1}, [
        ("begin", "until 900"), ("time 899", "ok"),
        ("issue UDP example.org 1 192.0.2.1", "ok"),
        ("time 900", "ok"), ("send", "timeout"), ("begin", "until 1800"),
        ("issue UDP example.org 1 192.0.2.2", "queries"),
    ]),
    ("expired issue costs nothing", "QRY-02 RET-02", {"queries": 1, "retries": 0}, [
        ("begin", "until 900"), ("time 900", "ok"),
        ("issue UDP example.org 1 192.0.2.1", "timeout"),
        ("begin", "until 1800"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
    ]),
    ("zero retries and distinct keys", "RET-01 RET-02 RET-03 QRY-02", {"retries": 0, "queries": 5}, [
        ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("drop", "ok"),
        ("issue UDP EXAMPLE.Org 1 192.0.2.1", "retries"),
        ("issue TCP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue UDP example.org 1 192.0.2.1", "retries"),
        ("issue UDP example.org 28 192.0.2.1", "ok"), ("send", "ok"),
        ("issue UDP www.example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue UDP example.org 1 192.0.2.2", "ok"), ("send", "ok"),
        ("issue UDP example.org 1 192.0.2.3", "queries"),
    ]),
    ("one TCP retry", "RET-01 RET-02 RET-03", {"retries": 1}, [
        ("begin", "until 900"),
        ("issue TCP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("begin", "until 900"),
        ("issue TCP Example.ORG 1 192.0.2.1", "ok"), ("drop", "ok"),
        ("issue TCP example.org 1 192.0.2.1", "retries"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
    ]),
    ("default cap survives resumption", "RET-01 RET-02 RET-04 QRY-04", {}, [
        ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue UDP example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("child", "ok"), ("begin", "until 900"),
        ("issue UDP Example.org 1 192.0.2.1", "ok"), ("send", "ok"),
        ("issue UDP ns.example.org 1 192.0.2.2", "ok"), ("send", "ok"),
        ("resume", "ok"), ("begin", "until 900"),
        ("issue UDP example.org 1 192.0.2.1", "retries"),
        ("issue UDP example.org 1 192.0.2.2", "ok"), ("send", "ok"),
    ]),
]

# Independent keys keep the per-server cap from masking the global default.
CASES.append(("default query ceiling", "QRY-02 QRY-05 RET-01", {},
              [("begin", "until 900")]
              + [event for i in range(64)
                 for event in [(f"issue UDP n{i}.example 1 192.0.2.1", "ok"),
                               ("send", "ok")]]
              + [("issue UDP last.example 1 192.0.2.1", "queries")]))
