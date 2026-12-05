#!/usr/bin/env bash

./output/queue_cleanup || exit 1

wt.exe -w -1 wsl.exe --cd "$PWD" ./output/sender
echo "Sender launched in a new terminal."

wt.exe -w -1 wsl.exe --cd "$PWD" ./output/receiver
echo "Receiver launched in a new terminal."

wt.exe -w -1 wsl.exe --cd "$PWD" ./output/adversary
echo "Adversary launched in a new terminal."
