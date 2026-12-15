#!/usr/bin/env bash
# Chay o MAY LOCAL (WSL/Git Bash co AWS CLI). Quan ly 2 EC2 cua lab.
#   infra.sh provision            tao/dung lai SG + controller + victim, ghi hosts.env, roi deploy
#   infra.sh sg                   them SSH 22 tu IP public hien tai vao SG (thay cis-refresh)
#   infra.sh deploy               day repo len controller roi victim, cap key SSH controller -> victim
#   infra.sh ssh [victim]         SSH vao controller, hoac qua controller vao victim (thay cis-connect)
#   infra.sh destroy [--with-sg]  terminate EC2 cua project (phai go yes), tuy chon xoa SG
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "$HERE/../common/lib.sh"
load_config
: "${AWS_REGION:=us-east-1}" "${PROJECT:=cis-benchmark}" "${SG_NAME:=cis-benchmark-sg}"
: "${INSTANCE_TYPE:=t3.small}" "${SSH_USER:=ubuntu}" "${SSH_KEY:=$HOME/.ssh/cis-benchmark.pem}"
export AWS_DEFAULT_REGION=$AWS_REGION AWS_PAGER=""
HOSTS="$ROOT/hosts.env"
# Giu kiem tra host key: chap nhan key lan dau, tu choi neu key doi.
SSHO=(-i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o BatchMode=yes)

# AWS CLI tren Windows tra CRLF, bo \r de IP khong dinh ky tu la.
ec2() { aws ec2 "$@" | tr -d '\r'; }
my_public_ip() { curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]'; }
ctl() { ssh "${SSHO[@]}" "$SSH_USER@$CONTROLLER_PUBLIC_IP" "$@"; }
vic() { ssh "${SSHO[@]}" "$SSH_USER@$VICTIM_PUBLIC_IP" "$@"; }
need_hosts() { [[ -f $HOSTS ]] || die "chua co hosts.env, chay infra.sh provision"; }

vpc_id() {
    if [[ -n ${AWS_SUBNET_ID:-} ]]; then
        ec2 describe-subnets --subnet-ids "$AWS_SUBNET_ID" --query 'Subnets[0].VpcId' --output text
    else
        ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text
    fi
}

sg_id() {
    ec2 describe-security-groups --filters "Name=group-name,Values=$SG_NAME" "Name=vpc-id,Values=$(vpc_id)" \
        --query 'SecurityGroups[0].GroupId' --output text | grep -v None || true
}

# Them rule ingress; rule da co (Duplicate) thi bo qua. Khong xoa rule cu.
sg_allow() {
    local out
    out=$(ec2 authorize-security-group-ingress --group-id "$1" --ip-permissions "$2" 2>&1) && return 0
    grep -q 'InvalidPermission.Duplicate' <<< "$out" || die "$out"
}

ensure_sg() {
    local id ip
    id=$(sg_id)
    if [[ -z $id ]]; then
        id=$(ec2 create-security-group --group-name "$SG_NAME" --description "Security group for CIS Benchmark Lab" \
            --vpc-id "$(vpc_id)" --tag-specifications "ResourceType=security-group,Tags=[{Key=Project,Value=$PROJECT}]" \
            --query GroupId --output text)
        echo "Tao SG $id" >&2
    fi
    ip=$(my_public_ip)
    sg_allow "$id" "IpProtocol=tcp,FromPort=$SSH_PORT,ToPort=$SSH_PORT,IpRanges=[{CidrIp=$ip/32,Description=SSH from local}]"
    sg_allow "$id" "IpProtocol=tcp,FromPort=$SSH_PORT,ToPort=$SSH_PORT,UserIdGroupPairs=[{GroupId=$id,Description=Internal SSH}]"
    sg_allow "$id" "IpProtocol=tcp,FromPort=$TLS_PORT,ToPort=$TLS_PORT,UserIdGroupPairs=[{GroupId=$id,Description=Internal TLS syslog}]"
    echo "$id"
}

# Dung lai EC2 cung tag Name/Project/Role neu co (start neu dang stop), khong thi tao moi.
ensure_instance() {
    local name=$1 role=$2 sg=$3 ami=$4 dev=$5 id state net=()
    read -r id state < <(ec2 describe-instances --filters "Name=tag:Name,Values=$name" "Name=tag:Project,Values=$PROJECT" \
        "Name=tag:Role,Values=$role" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
        --query 'Reservations[].Instances[0].[InstanceId,State.Name]' --output text | head -n1) || true
    if [[ -n ${id:-} ]]; then
        echo "Dung lai $name ($id, $state)" >&2
        [[ $state == stopped || $state == stopping ]] && { ec2 wait instance-stopped --instance-ids "$id"; ec2 start-instances --instance-ids "$id" >/dev/null; }
    else
        [[ -n ${AWS_SUBNET_ID:-} ]] && net=(--subnet-id "$AWS_SUBNET_ID" --associate-public-ip-address)
        id=$(ec2 run-instances --image-id "$ami" --instance-type "$INSTANCE_TYPE" --key-name "$AWS_KEY_NAME" \
            --security-group-ids "$sg" "${net[@]}" \
            --block-device-mappings "DeviceName=$dev,Ebs={VolumeSize=20,VolumeType=gp3,DeleteOnTermination=true}" \
            --metadata-options HttpTokens=required,HttpEndpoint=enabled \
            --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$name},{Key=Project,Value=$PROJECT},{Key=Role,Value=$role}]" \
            --query 'Instances[0].InstanceId' --output text)
        echo "Tao $name ($id)" >&2
    fi
    ec2 wait instance-running --instance-ids "$id"
    echo "$id"
}

wait_ssh() {
    local i
    for i in $(seq 1 30); do
        ssh "${SSHO[@]}" "$SSH_USER@$1" true 2>/dev/null && return 0
        sleep 5
    done
    die "khong SSH duoc vao $1"
}

cmd_provision() {
    local c sg ami dev cid vid
    for c in aws ssh scp git curl; do command -v "$c" >/dev/null || die "thieu lenh $c"; done
    aws sts get-caller-identity --query Arn --output text || die "AWS credentials khong hop le/het han"
    read -r ami dev < <(ec2 describe-images --owners 099720109477 \
        --filters 'Name=name,Values=ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*' Name=state,Values=available \
        --query 'sort_by(Images,&CreationDate)[-1].[ImageId,RootDeviceName]' --output text)
    sg=$(ensure_sg)
    cid=$(ensure_instance "$CONTROLLER_NAME" controller "$sg" "$ami" "$dev")
    vid=$(ensure_instance "$VICTIM_NAME" victim "$sg" "$ami" "$dev")
    write_hosts "$cid" "$vid"
    wait_ssh "$CONTROLLER_PUBLIC_IP"; wait_ssh "$VICTIM_PUBLIC_IP"
    cmd_deploy
}

# Ghi IP that cua 2 may vao hosts.env (quyen 600) va nap lai.
write_hosts() {
    local q='Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress]' cpub cpriv vpub vpriv
    read -r cpub cpriv < <(ec2 describe-instances --instance-ids "$1" --query "$q" --output text)
    read -r vpub vpriv < <(ec2 describe-instances --instance-ids "$2" --query "$q" --output text)
    (umask 077; printf 'CONTROLLER_ID=%s\nCONTROLLER_PUBLIC_IP=%s\nCONTROLLER_IP=%s\nVICTIM_ID=%s\nVICTIM_PUBLIC_IP=%s\nVICTIM_IP=%s\n' \
        "$1" "$cpub" "$cpriv" "$2" "$vpub" "$vpriv" > "$HOSTS")
    load_config
    cat "$HOSTS"
}

cmd_sg() {
    local id
    id=$(ensure_sg)
    echo "SG $id da cho phep SSH tu $(my_public_ip)/32"
    # IP public doi sau khi stop/start lab: cap nhat hosts.env neu da co.
    [[ -f $HOSTS && -n ${CONTROLLER_ID:-} ]] && write_hosts "$CONTROLLER_ID" "$VICTIM_ID"
    return 0
}

# Day repo (ban da commit) + config.env + hosts.env len controller ~/cis, roi controller chep sang victim.
cmd_deploy() {
    local pub hostkey f
    need_hosts
    # Xoa code cu truoc khi giai nen de file da xoa/doi ten trong repo khong con sot lai;
    # giu reports/ va cac file .env.
    git -C "$ROOT" archive --format=tar HEAD |
        ctl "mkdir -p ~/cis && find ~/cis -mindepth 1 -maxdepth 1 ! -name reports ! -name '*.env' -exec rm -rf {} + && tar -xf - -C ~/cis"
    for f in config.env hosts.env; do
        [[ -f $ROOT/$f ]] && scp "${SSHO[@]}" -q "$ROOT/$f" "$SSH_USER@$CONTROLLER_PUBLIC_IP:cis/$f"
    done
    ctl "chmod 600 ~/cis/*.env 2>/dev/null; [ -f ~/.ssh/cis-controller ] || ssh-keygen -q -t ed25519 -N '' -C cis-controller -f ~/.ssh/cis-controller"
    pub=$(ctl cat .ssh/cis-controller.pub)
    # Chi lam duoc khi victim chua harden (SSH tu local con vao duoc).
    if vic "grep -qxF '$pub' ~/.ssh/authorized_keys || echo '$pub' >> ~/.ssh/authorized_keys"; then
        hostkey=$(vic cat /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $1, $2}')
        ctl "ssh-keygen -F $VICTIM_IP >/dev/null || echo '$VICTIM_IP $hostkey' >> ~/.ssh/known_hosts"
    else
        echo "Bo qua cap key: victim khong SSH truc tiep duoc (da harden?)" >&2
    fi
    ctl "cat > ~/.ssh/config.d-cis <<EOF
Host victim
    HostName $VICTIM_IP
    User $SSH_USER
    IdentityFile ~/.ssh/cis-controller
    StrictHostKeyChecking yes
EOF
grep -q config.d-cis ~/.ssh/config 2>/dev/null || { echo 'Include ~/.ssh/config.d-cis' | cat - ~/.ssh/config 2>/dev/null > ~/.ssh/config.new; mv ~/.ssh/config.new ~/.ssh/config; chmod 600 ~/.ssh/config; }
tar -C ~ --exclude=cis/reports -cf - cis | ssh victim 'mkdir -p ~/cis && find ~/cis -mindepth 1 -maxdepth 1 ! -name reports -exec rm -rf {} + && tar -xf - -C ~' && ssh victim sudo -n true && echo 'deploy OK: controller -> victim'"
}

cmd_ssh() {
    need_hosts
    if [[ ${1:-} == victim ]]; then
        ssh -t "${SSHO[@]/BatchMode=yes/BatchMode=no}" "$SSH_USER@$CONTROLLER_PUBLIC_IP" ssh -t victim
    else
        ssh "${SSHO[@]/BatchMode=yes/BatchMode=no}" "$SSH_USER@$CONTROLLER_PUBLIC_IP"
    fi
}

cmd_destroy() {
    local ids ans sg
    ids=$(ec2 describe-instances --filters "Name=tag:Project,Values=$PROJECT" \
        "Name=instance-state-name,Values=pending,running,stopping,stopped" \
        --query 'Reservations[].Instances[].InstanceId' --output text)
    if [[ -n $ids ]]; then
        ec2 describe-instances --instance-ids $ids --query 'Reservations[].Instances[].[InstanceId,Tags[?Key==`Name`]|[0].Value,State.Name]' --output text
        read -rp "Terminate cac EC2 tren? Go yes: " ans
        [[ $ans == yes ]] || die "huy"
        # shellcheck disable=SC2086
        ec2 terminate-instances --instance-ids $ids >/dev/null && ec2 wait instance-terminated --instance-ids $ids
        echo "Da terminate: $ids"
    fi
    if [[ ${1:-} == --with-sg ]]; then
        sg=$(sg_id)
        [[ -z $sg ]] || { ec2 delete-security-group --group-id "$sg" && echo "Da xoa SG $sg"; }
    fi
}

case ${1:-} in
    provision) cmd_provision ;;
    sg) cmd_sg ;;
    deploy) cmd_deploy ;;
    ssh) shift; cmd_ssh "$@" ;;
    destroy) shift; cmd_destroy "$@" ;;
    *) sed -n '2,7p' "$0"; exit 2 ;;
esac
