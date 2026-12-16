#!/usr/bin/env bash
# BB LTI Tester in AWS, for short test sessions. Run it from anywhere.
#
#   aws/lti-tester.sh create     # first time only: builds the stack, deploys the code, leaves it running
#   aws/lti-tester.sh start      # start the server and point both CloudFront addresses at it (3-5 min)
#   aws/lti-tester.sh stop       # stop the server (no compute charges while stopped)
#   aws/lti-tester.sh status     # server state and the two public addresses
#   aws/lti-tester.sh deploy     # push the current server.py, static/ and requirements.txt to both copies
#   aws/lti-tester.sh dashboard [lti11|lti13]   # private tunnel to a copy's dashboard (needs the
#                                               # Session Manager plugin: brew install --cask session-manager-plugin)
#   aws/lti-tester.sh delete     # remove everything (stack, origin secret)
#
# AWS profile Developer-874972061024 by default (override with AWS_PROFILE). Region us-east-1.
set -euo pipefail
export AWS_PROFILE="${AWS_PROFILE:-Developer-874972061024}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_PAGER=""
STACK="${LTI_TESTER_STACK:-bb-lti-tester}"
SECRET_PARAM="/${STACK}/origin-secret"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BUCKET="${LTI_TESTER_BUCKET:-aws-sam-cli-managed-default-samclisourcebucket-3b9fu1falkfm}"

out() { aws cloudformation describe-stacks --stack-name "$STACK" \
          --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
iid() { out InstanceId; }

ssm_run() {   # ssm_run <script file> : run a shell script on the server, print its output
  local id cmd status
  id="$(iid)"
  cmd="$(aws ssm send-command --instance-ids "$id" --document-name AWS-RunShellScript \
          --timeout-seconds 900 --comment "$STACK maintenance" \
          --parameters "$(python3 -c 'import json,sys; print(json.dumps({"commands": open(sys.argv[1]).read().splitlines()}))' "$1")" \
          --query Command.CommandId --output text)"
  while :; do
    sleep 4
    status="$(aws ssm get-command-invocation --command-id "$cmd" --instance-id "$id" --query Status --output text 2>/dev/null || echo Pending)"
    case "$status" in Pending|InProgress|Delayed) continue ;; esac
    break
  done
  aws ssm get-command-invocation --command-id "$cmd" --instance-id "$id" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text | tail -40
  [ "$status" = Success ] || { echo "Remote step failed: $status" >&2; return 1; }
}

wait_ssm() {   # wait until the SSM agent on the server is online
  local id; id="$(iid)"
  for _ in $(seq 1 60); do
    [ "$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$id" \
          --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null)" = Online ] && return 0
    sleep 5
  done
  echo "The server's SSM agent did not come online" >&2; return 1
}

deploy() {
  local tmp key url l11 l13 secret
  tmp="$(mktemp -d)"
  COPYFILE_DISABLE=1 tar -C "$ROOT" -czf "$tmp/app.tgz" server.py requirements.txt static
  key="lti-tester/app-$(date +%s).tgz"
  aws s3 cp --only-show-errors "$tmp/app.tgz" "s3://$BUCKET/$key"
  url="$(aws s3 presign "s3://$BUCKET/$key" --expires-in 900)"
  l11="$(out Lti11Url)"; l11="${l11#https://}"
  l13="$(out Lti13Url)"; l13="${l13#https://}"
  cat > "$tmp/deploy.sh" <<EOF
set -euo pipefail
cd /tmp && curl -fsS -o app.tgz '$url'
SECRET=\$(aws ssm get-parameter --region $AWS_REGION --name '$SECRET_PARAM' --with-decryption --query Parameter.Value --output text)
for copy in lti11:8081:$l11 lti13:8080:$l13; do
  name=\${copy%%:*}; rest=\${copy#*:}; port=\${rest%%:*}; domain=\${rest#*:}
  dir=/opt/\$name
  mkdir -p \$dir && tar -xzf /tmp/app.tgz -C \$dir
  [ -x \$dir/venv/bin/python ] || python3.11 -m venv \$dir/venv
  \$dir/venv/bin/pip install -q -r \$dir/requirements.txt
  id -u lti >/dev/null 2>&1 || useradd --system --no-create-home lti
  chown -R lti:lti \$dir
  cat > /etc/systemd/system/\$name.service <<UNIT
[Unit]
Description=BB LTI Tester (\$name)
After=network-online.target
[Service]
User=lti
WorkingDirectory=\$dir
Environment=NGROK_DOMAIN=\$domain
ExecStart=\$dir/venv/bin/uvicorn server:app --host 127.0.0.1 --port \$port --log-level warning
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
done
umask 077
cat > /etc/nginx/conf.d/lti.conf <<NGX
map \\\$http_x_lti_copy \\\$lti_upstream { lti11 127.0.0.1:8081; lti13 127.0.0.1:8080; default ""; }
server {
  listen 80 default_server;
  server_name _;
  client_max_body_size 2m;
  if (\\\$http_x_origin_verify != "\$SECRET") { return 403; }
  if (\\\$lti_upstream = "") { return 403; }
  location / {
    proxy_pass http://\\\$lti_upstream;
    proxy_set_header X-Forwarded-For \\\$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Origin-Verify "";
    proxy_set_header X-Lti-Copy "";
  }
}
NGX
chmod 640 /etc/nginx/conf.d/lti.conf; chgrp nginx /etc/nginx/conf.d/lti.conf
nginx -t
systemctl daemon-reload
systemctl enable --now lti11 lti13 nginx
systemctl restart lti11 lti13 nginx
rm -f /tmp/app.tgz
sleep 2
for p in 8080 8081; do printf 'port %s: ' \$p; curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:\$p/jwks; done
EOF
  ssm_run "$tmp/deploy.sh"
  aws s3 rm --only-show-errors "s3://$BUCKET/$key"
  rm -rf "$tmp"
}

point_cdn() {   # update the stack so both distributions use the server's current public DNS
  local dns rc
  dns="$(aws ec2 describe-instances --instance-ids "$(iid)" --query 'Reservations[0].Instances[0].PublicDnsName' --output text)"
  set +e
  aws cloudformation update-stack --stack-name "$STACK" --use-previous-template --capabilities CAPABILITY_IAM \
    --parameters "ParameterKey=OriginDns,ParameterValue=$dns" ParameterKey=OriginSecret,UsePreviousValue=true \
                 ParameterKey=CloudFrontPrefixList,UsePreviousValue=true ParameterKey=InstanceType,UsePreviousValue=true \
                 ParameterKey=AmiId,UsePreviousValue=true >/dev/null 2>"/tmp/$STACK-update.err"
  rc=$?
  set -e
  if [ $rc -ne 0 ]; then
    grep -q "No updates are to be performed" "/tmp/$STACK-update.err" && { rm -f "/tmp/$STACK-update.err"; return 0; }
    cat "/tmp/$STACK-update.err" >&2; rm -f "/tmp/$STACK-update.err"; return 1
  fi
  rm -f "/tmp/$STACK-update.err"
  echo "Pointing CloudFront at $dns (a few minutes)..."
  aws cloudformation wait stack-update-complete --stack-name "$STACK"
}

status() {
  local st
  st="$(aws ec2 describe-instances --instance-ids "$(iid)" --query 'Reservations[0].Instances[0].State.Name' --output text)"
  echo "Server:  $st"
  echo "LTI 1.1: $(out Lti11Url)   (launch URL: $(out Lti11Url)/lti11)"
  echo "LTI 1.3: $(out Lti13Url)   (login: /oidc-login, redirect: /redirect, JWKS: /jwks)"
}

case "${1:-}" in
  create)
    if ! aws ssm get-parameter --name "$SECRET_PARAM" >/dev/null 2>&1; then
      aws ssm put-parameter --name "$SECRET_PARAM" --type SecureString --value "$(openssl rand -hex 32)" >/dev/null
    fi
    aws cloudformation deploy --stack-name "$STACK" --template-file "$HERE/lti-tester.yaml" --capabilities CAPABILITY_IAM \
      --parameter-overrides "OriginSecret=$(aws ssm get-parameter --name "$SECRET_PARAM" --with-decryption --query Parameter.Value --output text)"
    wait_ssm
    # cloud-init may still be installing packages
    printf 'cloud-init status --wait >/dev/null || true\necho ready\n' > "/tmp/$STACK-wait.sh"; ssm_run "/tmp/$STACK-wait.sh"; rm -f "/tmp/$STACK-wait.sh"
    deploy
    status ;;
  start)
    aws ec2 start-instances --instance-ids "$(iid)" >/dev/null
    aws ec2 wait instance-running --instance-ids "$(iid)"
    point_cdn
    wait_ssm
    status ;;
  stop)
    aws ec2 stop-instances --instance-ids "$(iid)" >/dev/null
    aws ec2 wait instance-stopped --instance-ids "$(iid)"
    status ;;
  status) status ;;
  deploy) deploy ;;
  dashboard)
    copy="${2:-lti13}"; port=8080; [ "$copy" = lti11 ] && port=8081
    echo "Open http://localhost:$port in your browser. Ctrl-C closes the tunnel."
    aws ssm start-session --target "$(iid)" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"$port\"],\"localPortNumber\":[\"$port\"]}" ;;
  delete)
    aws cloudformation delete-stack --stack-name "$STACK"
    aws cloudformation wait stack-delete-complete --stack-name "$STACK"
    aws ssm delete-parameter --name "$SECRET_PARAM" ;;
  *) sed -n '2,13p' "$0"; exit 1 ;;
esac
