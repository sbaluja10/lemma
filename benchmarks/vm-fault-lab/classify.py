"""Closed-set hypothesis rules for this lab, frozen before scoring."""
import sys


def predict(dns, tcp, udp):
    if dns == tcp == udp == "Ok":
        return "healthy"
    if dns != "Ok" and tcp == udp == "Ok":
        return "dns"
    if dns == udp == "Ok":
        if tcp == "AddrNotAvailable":
            return "ports"
        if tcp == "TimedOut":
            return "policy"
    if dns == tcp == "Ok" and udp == "PermissionDenied":
        return "snat"
    if dns != "Ok" and tcp == "TimedOut" and udp in ("WouldBlock", "TimedOut"):
        return "loss"
    return "unknown"


if __name__ == "__main__":
    for line in sys.stdin:
        print(predict(*line.split()))
