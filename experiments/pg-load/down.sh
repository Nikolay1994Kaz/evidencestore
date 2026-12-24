#!/usr/bin/env bash
for u in esmcp mcp db store; do systemctl --user stop es-load-$u; done
