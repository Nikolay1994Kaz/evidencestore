#!/usr/bin/env bash
# Как start.sh настоящего образа: адрес и порт — из HOST и PORT, остальные
# аргументы (сертификат и ключ) — серверу.
exec python3 webui.py "$@"
