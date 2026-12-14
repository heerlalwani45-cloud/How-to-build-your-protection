
import hashlib
import hmac
import json

import wire
import labusers
import protocol


# 1. SECURITY SETTINGS

SECRET = b"ToyCar-Student-Project-2026-Strong-Secret"

USER_ACTIONS = {
    "student": ["move"]
}


# 2. CREATE REQUEST

def create_request(command, user, client_state):

    # Increase the request number
    number = client_state.get("sequence", 0) + 1
    client_state["sequence"] = number

    password = client_state.get("password", "")

    body = json.dumps({"command": command})

    headers = {
        "X-User": user,
        "X-Pass": password,
        "X-Sequence": str(number)
    }

    # Create a security code for the request
    message = json.dumps({
        "method": "POST",
        "path": "/car/command",
        "user": user,
        "sequence": number,
        "body": body
    }, sort_keys=True, separators=(",", ":")).encode()

    mac = hmac.new(SECRET, message, hashlib.sha256).hexdigest()

    headers["X-MAC"] = mac

    return wire.new_request(
        path="/car/command",
        headers=headers,
        body=body
    )


# 3. VERIFY REQUEST

def verify_request(request, server_state):

    try:
        user = wire.header(request, "X-User")
        password = wire.header(request, "X-Pass")
        number = int(wire.header(request, "X-Sequence"))
        received_mac = wire.header(request, "X-MAC")

        # Check username and password
        if user == "" or password == "":
            return {"ok": False, "reason": "Missing login details"}

        if not labusers.check_password(user, password):
            return {"ok": False, "reason": "Incorrect password"}

        # Check request number
        if number <= 0:
            return {"ok": False, "reason": "Invalid request number"}

        body = request["body"]

        # Check whether the request was changed
        message = json.dumps({
            "method": request["method"],
            "path": request["path"],
            "user": user,
            "sequence": number,
            "body": body
        }, sort_keys=True, separators=(",", ":")).encode()

        correct_mac = hmac.new(
            SECRET, message, hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(received_mac, correct_mac):
            return {"ok": False, "reason": "Request was changed"}

        # Prevent old requests from being used again
        if "last_sequence" not in server_state:
            server_state["last_sequence"] = {}

        last_number = server_state["last_sequence"].get(user, 0)

        if number <= last_number:
            return {"ok": False, "reason": "Old request detected"}

        # Read the command
        data = json.loads(body)
        command = str(data.get("command", "")).upper()

        if command == "":
            return {"ok": False, "reason": "Missing command"}

        server_state["last_sequence"][user] = number

        return {
            "ok": True,
            "user": user,
            "command": command
        }

    except (ValueError, TypeError, KeyError, AttributeError):
        return {"ok": False, "reason": "Invalid request"}


# 4. CHECK USER PERMISSION

def authorize(user, action, server_state):

    if user in USER_ACTIONS:
        if action in USER_ACTIONS[user]:
            return True

    return False


# 5. MAINTENANCE AUTHENTICATION

def maintenance_auth(request, server_state):

    try:
        data = wire.json_body(request)
        code = str(data.get("code", ""))

        if hmac.compare_digest(code, protocol.MAINTENANCE_CODE):
            return {"ok": True}

        return {"ok": False}

    except (ValueError, TypeError, AttributeError):
        return {"ok": False}
