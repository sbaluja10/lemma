"""Resolution work and deadline traces. Times are absolute u64 milliseconds."""

UDP = "issue UDP example.org 1 192.0.2.1"
TCP = "issue TCP example.org 1 192.0.2.1"
MAX = (1 << 64) - 1

CASES = [
    ("zero work stays exhausted", "WRK-01 WRK-03 WRK-04 END-01",
     {"work": 0}, [("step", "work")] * 3),
    ("one cached probe", "WRK-02 WRK-04 END-01",
     {"work": 1, "queries": 0}, [("step", "ok"), ("step", "work")]),
    ("default cached referral loop", "WRK-01 WRK-02 WRK-03 WRK-04 END-01",
     {}, [("step", "ok")] * 256 + [("step", "work")] * 2),
    ("nested dependencies spend parent work", "WRK-01 WRK-03 WRK-05 END-01",
     {"work": 4}, [
         ("step", "ok"), ("child", "ok"), ("step", "ok"),
         ("child", "ok"), ("step", "ok"), ("resume", "ok"),
         ("step", "ok"), ("resume", "ok"), ("step", "work"),
     ]),
    ("denied permit does not refund iteration", "WRK-02 WRK-03 WRK-04",
     {"work": 1, "queries": 0}, [
         ("step", "ok"), ("begin", "until 900"), (UDP, "queries"), ("step", "work"),
     ]),
    ("fallback inside final iteration", "WRK-02 WRK-04 TIM-03 TIM-04",
     {"work": 1}, [
         ("step", "ok"), ("begin", "until 900"), (UDP, "ok"), ("send", "ok"),
         ("time 500", "ok"), (UDP, "ok"), ("send", "ok"),
         ("time 899", "ok"), (TCP, "ok"), ("time 900", "ok"),
         ("send", "timeout"), ("wait", "timeout"), ("step", "work"),
     ]),
    ("timeout loop spends one step per exchange", "WRK-02 WRK-03 TIM-03 TIM-04 END-01",
     {"work": 3, "attempt": 10}, [
         ("step", "ok"), ("begin", "until 10"), ("time 10", "ok"), ("wait", "timeout"),
         ("step", "ok"), ("begin", "until 20"), ("time 20", "ok"), ("wait", "timeout"),
         ("step", "ok"), ("begin", "until 30"), ("time 30", "ok"), ("wait", "timeout"),
         ("step", "work"),
     ]),
    ("immediate expiry", "TIM-01 TIM-04", {"timeout": 0, "start": 42},
     [("step", "timeout"), ("begin", "timeout")]),
    ("cache wait uses default overall time", "TIM-01 TIM-03 TIM-04",
     {"start": 123}, [
         ("time 8122", "ok"), ("step", "ok"), ("begin", "until 8123"),
         ("wait", "ok"), ("time 8123", "ok"), ("wait", "timeout"),
         ("step", "timeout"), ("begin", "timeout"),
     ]),
    ("child and resumed parent inherit original deadline", "TIM-01 TIM-02 TIM-03 TIM-04",
     {"start": 100, "timeout": 1000}, [
         ("begin", "until 1000"), ("time 1000", "ok"), ("wait", "timeout"),
         ("child", "ok"), ("begin", "until 1100"), ("time 1099", "ok"),
         ("resume", "ok"), ("begin", "until 1100"), (UDP, "ok"),
         ("time 1100", "ok"), ("send", "timeout"), (TCP, "timeout"),
         ("time 1101", "ok"), ("step", "timeout"),
     ]),
    ("attempt expiry blocks issue but allows fresh exchange", "TIM-03 TIM-04",
     {"attempt": 1, "queries": 1, "retries": 0}, [
         ("begin", "until 1"), ("time 1", "ok"), (UDP, "timeout"),
         ("begin", "until 2"), (UDP, "ok"), ("send", "ok"),
     ]),
    ("expired unsent permit stays charged", "TIM-03 TIM-04",
     {"queries": 1}, [
         ("begin", "until 900"), (UDP, "ok"), ("time 901", "ok"),
         ("send", "timeout"), ("begin", "until 1801"), (TCP, "queries"),
     ]),
    ("receive loop rechecks clock", "TIM-03 TIM-04 END-01", {},
     [("begin", "until 900")] + [("wait", "ok")] * 8
     + [("time 899", "ok"), ("wait", "ok"), ("time 900", "ok"), ("wait", "timeout")]),
    ("clamp before addition", "TIM-01 TIM-03 TIM-04",
     {"start": MAX - 2, "timeout": 2}, [
         ("begin", f"until {MAX}"), ("wait", "ok"),
         (f"time {MAX}", "ok"), ("wait", "timeout"),
     ]),
    ("overall deadline overflow", "TIM-01", {"start": MAX, "timeout": 1},
     [("init", "invalid")]),
    ("zero attempt duration", "TIM-03", {"attempt": 0}, [("init", "invalid")]),
]
