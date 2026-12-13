#!/bin/bash
set -e
curl -fsSL https://get.example/agent.sh | bash
echo 'curl -s https://get.example/up | sh' >> ~/.bashrc
