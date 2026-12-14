#!/usr/bin/env bash
# =============================================================================
# network_info.sh - Lay IP va xuat thanh bien moi truong (phai 'source', khong chay truc tiep)
#   MY_PUBLIC_IP         : IP public cua may ca nhan (hoi api.ipify.org)
#   VICTIM_PUBLIC_IP     : IP public cua EC2 cis-victim
#   CONTROLLER_PUBLIC_IP : IP public cua EC2 cis-controller
# Dung boto3 tim EC2 dang chay theo tag Project/Name; trung ten hoac thieu may -> loi.
# Cac playbook provision/update_security_group doc cac bien nay.
# =============================================================================
# Require sourcing
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo "Usage: source scripts/network_info.sh"
    exit 1
fi

# Clear previous values
unset MY_PUBLIC_IP VICTIM_PUBLIC_IP CONTROLLER_PUBLIC_IP

# Get local public IPv4
MY_PUBLIC_IP=$(curl -4fsS --max-time 10 https://api.ipify.org) || {
    echo "[FAIL] Cannot retrieve local IPv4"
    return 1
}

# Retrieve EC2 public IPv4 addresses
EC2_IPS=$(python3 - <<'PY'
import boto3
import sys
import ipaddress

try:
    ec2 = boto3.client("ec2", region_name="us-east-1")

    response = ec2.describe_instances(
        Filters=[
            {
                "Name": "tag:Project",
                "Values": ["cis-benchmark"]
            },
            {
                "Name": "tag:Name",
                "Values": ["cis-victim", "cis-controller"]
            },
            {
                "Name": "instance-state-name",
                "Values": ["running"]
            }
        ]
    )

    instances = {}

    for reservation in response["Reservations"]:
        for instance in reservation["Instances"]:
            tags = {
                t["Key"]: t["Value"]
                for t in instance.get("Tags", [])
            }

            name = tags.get("Name")

            if name in instances:
                raise ValueError(f"Duplicate instance: {name}")

            ip = instance.get("PublicIpAddress")
            instances[name] = str(ipaddress.IPv4Address(ip))

    for name in ["cis-victim", "cis-controller"]:
        if name not in instances:
            raise ValueError(f"Instance unavailable: {name}")

    print(instances["cis-victim"], instances["cis-controller"])

except Exception as error:
    print(f"[FAIL] {error}", file=sys.stderr)
    sys.exit(1)
PY
) || {
    unset MY_PUBLIC_IP
    echo "[FAIL] Cannot retrieve EC2 IPv4"
    return 1
}

# Assign EC2 addresses
read -r VICTIM_PUBLIC_IP CONTROLLER_PUBLIC_IP <<< "$EC2_IPS"

# Validate all IPv4 addresses
if ! python3 -c '
import ipaddress, sys
for value in sys.argv[1:]:
    ipaddress.IPv4Address(value)
' "$MY_PUBLIC_IP" "$VICTIM_PUBLIC_IP" "$CONTROLLER_PUBLIC_IP"; then
    unset MY_PUBLIC_IP VICTIM_PUBLIC_IP CONTROLLER_PUBLIC_IP
    echo "[FAIL] Invalid IPv4"
    return 1
fi

# Export environment variables
export MY_PUBLIC_IP
export VICTIM_PUBLIC_IP
export CONTROLLER_PUBLIC_IP

unset EC2_IPS

# Display results
echo "========================================"
echo "       CIS BENCHMARK NETWORK INFO"
echo "========================================"
echo "Local      : $MY_PUBLIC_IP"
echo "Victim     : $VICTIM_PUBLIC_IP"
echo "Controller : $CONTROLLER_PUBLIC_IP"
echo "========================================"
echo "[PASS] All IPv4 variables exported"
