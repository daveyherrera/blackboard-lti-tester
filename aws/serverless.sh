#!/usr/bin/env bash
# Hosted LTI 1.3 tester stack (template.yaml). macOS.
#
#   aws/serverless.sh init-secrets <test|prod>   # create the origin-verify secret in SSM if absent (never printed)
#   aws/serverless.sh build <test|prod>          # stage .lambda-src/ only
#   aws/serverless.sh deploy <test|prod>         # stage, sam deploy (no sam build), invalidate /static/*
#   aws/serverless.sh status <test|prod>
#   aws/serverless.sh logs <test|prod>           # tail the Lambda log
#   aws/serverless.sh delete <test|prod>         # asks first; the table (Retain) and the SSM secret stay
#
# Environment overrides: AWS_PROFILE (default Developer-874972061024), AWS_REGION (us-east-1),
# SAM_BUCKET, COGNITO_ISSUER, COGNITO_CLIENT_ID (required for prod), ALARM_TOPIC_ARN.
# Signing keys are per tenant and live in the DynamoDB table; there is no signing-key secret.
set -euo pipefail

export AWS_PROFILE="${AWS_PROFILE:-Developer-874972061024}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
SAM_BUCKET="${SAM_BUCKET:-aws-sam-cli-managed-default-samclisourcebucket-3b9fu1falkfm}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Admin pool of the dashboard (bb-registration-test stack outputs, admin-test.partners.blackboard.com).
TEST_POOL_ID="us-east-1_u8sj4PYXw"
TEST_CLIENT_ID="610hcs2lv9a612fsdre3akvaqs"
# Prod values are not wired yet: pass COGNITO_ISSUER and COGNITO_CLIENT_ID (admin.partners.blackboard.com pool).
ALARM_TOPIC_DEFAULT="arn:aws:sns:us-east-1:874972061024:ses-bounces-complaints"

cmd="${1:-}"; ENV_NAME="${2:-}"
case "$ENV_NAME" in test|prod) ;; *) echo "usage: $0 <init-secrets|build|deploy|status|logs|delete> <test|prod>" >&2; exit 2;; esac
STACK="bb-lti-tester-$ENV_NAME"
SECRET_PARAM="/bb-lti-tester/$ENV_NAME/origin-secret"

stage() {   # build .lambda-src/: the app files, static/, and arm64 / Python 3.12 wheels (no Docker, no sam build)
  local d="$ROOT/.lambda-src"
  rm -rf "$d"; mkdir -p "$d"
  (cd "$ROOT" && cp server.py store.py store_dynamo.py auth.py lambda_handler.py "$d"/ && cp -R static "$d"/static)
  python3 -m pip install --quiet --disable-pip-version-check --platform manylinux2014_aarch64 --implementation cp \
    --python-version 3.12 --only-binary=:all: --target "$d" -r "$ROOT/requirements-lambda.txt"
  find "$d" -name __pycache__ -prune -exec rm -rf {} +
  find "$d" -name '*.dist-info' -prune -exec rm -rf {} +
  echo "staged $d: $(du -sh "$d" | cut -f1)" >&2
}

case "$cmd" in
  init-secrets)
    if aws ssm get-parameter --name "$SECRET_PARAM" >/dev/null 2>&1; then
      echo "origin secret already exists ($SECRET_PARAM)"
    else
      aws ssm put-parameter --name "$SECRET_PARAM" --type SecureString --value "$(openssl rand -hex 32)" >/dev/null
      echo "created $SECRET_PARAM"
    fi ;;

  build)
    stage ;;

  deploy)
    if [ "$ENV_NAME" = test ]; then
      ISSUER="${COGNITO_ISSUER:-https://cognito-idp.$AWS_REGION.amazonaws.com/$TEST_POOL_ID}"
      CLIENT="${COGNITO_CLIENT_ID:-$TEST_CLIENT_ID}"
    else
      : "${COGNITO_ISSUER:?set COGNITO_ISSUER for prod}"; : "${COGNITO_CLIENT_ID:?set COGNITO_CLIENT_ID for prod}"
      ISSUER="$COGNITO_ISSUER"; CLIENT="$COGNITO_CLIENT_ID"
    fi
    TOPIC="${ALARM_TOPIC_ARN-$ALARM_TOPIC_DEFAULT}"
    SECRET="$(aws ssm get-parameter --name "$SECRET_PARAM" --with-decryption --query Parameter.Value --output text 2>/dev/null)" \
      || { echo "origin secret missing: run '$0 init-secrets $ENV_NAME' first" >&2; exit 1; }
    stage
    cd "$ROOT"
    sam deploy --template-file template.yaml --stack-name "$STACK" --s3-bucket "$SAM_BUCKET" --s3-prefix "$STACK" --region "$AWS_REGION" \
      --capabilities CAPABILITY_IAM --no-confirm-changeset --no-fail-on-empty-changeset \
      --parameter-overrides "Env=$ENV_NAME" "CognitoIssuer=$ISSUER" "CognitoClientId=$CLIENT" \
        "OriginVerifySecret=$SECRET" "AlarmTopicArn=$TOPIC"
    dist="$(aws cloudformation describe-stacks --stack-name "$STACK" \
      --query "Stacks[0].Outputs[?OutputKey=='DistributionId'].OutputValue" --output text)"
    # CachingOptimized keeps /static/* for a day; make a deploy visible at once (needs cloudfront:CreateInvalidation)
    aws cloudfront create-invalidation --distribution-id "$dist" --paths '/static/*' >/dev/null 2>&1 \
      || echo "note: could not invalidate /static/* (static files may be cached up to 24 h)" >&2
    "$0" status "$ENV_NAME" ;;

  status)
    aws cloudformation describe-stacks --stack-name "$STACK" \
      --query 'Stacks[0].[StackStatus,Outputs[].[OutputKey,OutputValue]]' --output text ;;

  logs)
    aws logs tail "/aws/lambda/$STACK" --since 30m --follow ;;

  delete)
    read -r -p "Delete stack $STACK? The table is kept; the origin secret stays in SSM. Type the stack name: " ans
    [ "$ans" = "$STACK" ] || { echo "cancelled"; exit 1; }
    aws cloudformation delete-stack --stack-name "$STACK"
    aws cloudformation wait stack-delete-complete --stack-name "$STACK"
    echo "deleted $STACK" ;;

  *) echo "usage: $0 <init-secrets|build|deploy|status|logs|delete> <test|prod>" >&2; exit 2 ;;
esac
