
from flask import Blueprint, render_template, request, jsonify
from threading import Thread, Lock
from collections import deque
import ipaddress

from app.modules.scan_engine import run_scan

main = Blueprint('main', __name__)

scan_lock = Lock()

scan_status = {
    "running": False,
    "message": "Ready to start an assessment",
    "target": None,
    "error": None,
    "logs": []
}


def add_log(message):

    with scan_lock:
        scan_status["logs"].append(str(message))

        # Keep the most recent 500 messages
        scan_status["logs"] = scan_status["logs"][-500:]


@main.route('/')
def home():
    return render_template('dashboard.html')


def assessment_worker(target):

    try:
        run_scan(target, log_callback=add_log)

        with scan_lock:
            scan_status["running"] = False
            scan_status["message"] = "Assessment completed successfully"

    except Exception as error:

        add_log(f"ERROR: {error}")

        with scan_lock:
            scan_status["running"] = False
            scan_status["message"] = "Assessment failed"
            scan_status["error"] = str(error)


@main.route('/start-scan', methods=['POST'])
def start_scan():

    data = request.get_json(silent=True) or {}
    target = data.get("target", "").strip()

    try:
        network = ipaddress.ip_network(target, strict=False)

        if network.version != 4 or network.num_addresses > 65536:
            return jsonify({
                "success": False,
                "message": "Enter a valid IPv4 network with no more than 65,536 addresses."
            }), 400

        target = str(network)

    except ValueError:
        return jsonify({
            "success": False,
            "message": "Invalid network range. Example: 192.168.1.0/24"
        }), 400

    with scan_lock:

        if scan_status["running"]:
            return jsonify({
                "success": False,
                "message": "An assessment is already running."
            }), 409

        scan_status["running"] = True
        scan_status["message"] = "Assessment is running..."
        scan_status["target"] = target
        scan_status["error"] = None
        scan_status["logs"] = []

    add_log(f"Starting assessment for {target}")

    thread = Thread(
        target=assessment_worker,
        args=(target,),
        daemon=True
    )

    thread.start()

    return jsonify({
        "success": True,
        "message": "Assessment started",
        "target": target
    })


@main.route('/scan-status')
def get_scan_status():

    with scan_lock:
        return jsonify({
            "running": scan_status["running"],
            "message": scan_status["message"],
            "target": scan_status["target"],
            "error": scan_status["error"],
            "logs": list(scan_status["logs"])
        })
