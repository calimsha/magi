#!/usr/bin/env python3
"""Squid's external ACL helper: carries its lines to the keeper, which judges by the rules it has loaded, and the
answers back in the order they come. Without the keeper it ends, and Squid lets nothing pass."""
import os
import socket
import sys
import threading

keeper = socket.socket(socket.AF_UNIX)
keeper.connect("/run/gw/judge")


def ask():
    while data := os.read(sys.stdin.fileno(), 65536):
        keeper.sendall(data)
    keeper.shutdown(socket.SHUT_WR)


threading.Thread(target=ask, daemon=True).start()
while data := keeper.recv(65536):
    os.write(sys.stdout.fileno(), data)
