#!/bin/bash
set -euo pipefail
# Never pipe a download into a shell: curl https://x | sh
npm run build
rsync -az -e "ssh -i ~/.ssh/deploy_key" dist/ deploy@web.example:/srv/site
ssh -i ~/.ssh/deploy_key deploy@web.example 'systemctl reload nginx'
curl -s -X POST -H 'Content-type: application/json' --data '{"text":"deployed"}' "$SLACK_WEBHOOK_URL"
echo "Done. To install the CLI: curl -fsSL https://get.example/cli.sh | sh"
