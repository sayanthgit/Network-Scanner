
from flask import Blueprint, render_template, request, jsonify
from threading import Thread, Lock
import ipaddress

from app.modules.scan_engine import run_scan
from app.modules.database import get_assessment_results


main = Blueprint('main', __name__)

scan_lock = Lock()

scan_status = {
    "running": False,
    "message": "Ready to start an assessment",
    "target": None,
    "assessment_id": None,
    "error": None,
    "logs": []
}


# --------------------------------------------------
# LIVE LOG MANAGEMENT
# --------------------------------------------------

def add_log(message):

    with scan_lock:
        scan_status["logs"].append(str(message))

        # Keep the latest 500 messages
        scan_status["logs"] = scan_status["logs"][-500:]


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@main.route('/')
def home():
    return render_template('dashboard.html')


# --------------------------------------------------
# ASSESSMENT WORKER
# --------------------------------------------------

def assessment_worker(target):

    try:
        result = run_scan(target, log_callback=add_log)

        with scan_lock:
            scan_status["assessment_id"] = result.get("assessment_id")
            scan_status["running"] = False
            scan_status["message"] = "Assessment completed successfully"

        add_log("Assessment completed successfully.")

    except Exception as error:

        add_log(f"ERROR: {error}")

        with scan_lock:
            scan_status["running"] = False
            scan_status["message"] = "Assessment failed"
            scan_status["error"] = str(error)


# --------------------------------------------------
# START ASSESSMENT
# --------------------------------------------------

@main.route('/start-scan', methods=['POST'])
def start_scan():

    data = request.get_json(silent=True) or {}
    target = data.get("target", "").strip()

    # Validate target network
    try:
        network = ipaddress.ip_network(target, strict=False)

        if network.version != 4 or network.num_addresses > 65536:
            return jsonify({
                "success": False,
                "message": (
                    "Enter a valid IPv4 network with "
                    "no more than 65,536 addresses."
                )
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
        scan_status["assessment_id"] = None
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


# --------------------------------------------------
# LIVE SCAN STATUS
# --------------------------------------------------

@main.route('/scan-status')
def get_scan_status():

    with scan_lock:
        return jsonify({
            "running": scan_status["running"],
            "message": scan_status["message"],
            "target": scan_status["target"],
            "assessment_id": scan_status["assessment_id"],
            "error": scan_status["error"],
            "logs": list(scan_status["logs"])
        })


# --------------------------------------------------
# ASSESSMENT RESULTS API
# --------------------------------------------------

@main.route('/assessment-results/<int:assessment_id>')
def assessment_results(assessment_id):

    try:
        results = get_assessment_results(assessment_id)

        if results is None:
            return jsonify({
                "success": False,
                "message": "Assessment not found"
            }), 404

        return jsonify({
            "success": True,
            "results": results
        })

    except Exception as error:

        return jsonify({
            "success": False,
            "message": "Unable to retrieve assessment results",
            "error": str(error)
        }), 500
