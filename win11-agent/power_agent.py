#!/usr/bin/env python3
"""Windows 11 agent for authenticated, outbound-only remote power commands."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


AGENT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = AGENT_DIR / "config.json"
DESIRED_STATES = {"WAKE", "SLEEP", "HIBERNATE"}
USER_AGENT = "RemotePowerControlAgent/1.0"


class AgentError(Exception):
    """An expected configuration, network, or power-operation failure."""


def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.is_file():
        raise AgentError(
            f"Missing {CONFIG_PATH}. Copy config.example.json to config.json "
            "and set the Worker URL and API token."
        )
    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AgentError(f"Could not read agent configuration: {exc}") from exc

    required = ("api_base_url", "api_token", "machine_id")
    if not isinstance(config, dict) or any(not config.get(key) for key in required):
        raise AgentError(f"Configuration must define: {', '.join(required)}")
    if not str(config["api_base_url"]).startswith("https://"):
        raise AgentError("api_base_url must use HTTPS.")
    if config["api_token"] == "REPLACE_WITH_A_LONG_RANDOM_SECRET":
        raise AgentError("Replace the example API token in config.json.")
    return config


def setup_logging(config: dict[str, Any]) -> None:
    log_path = Path(config.get("log_file", "logs/power_agent.log"))
    if not log_path.is_absolute():
        log_path = AGENT_DIR / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(log_path, encoding="utf-8")],
    )


def request_json(
    config: dict[str, Any],
    path: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base_url = str(config["api_base_url"]).rstrip("/")
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        f"{base_url}{path}",
        data=body,
        method=method,
        headers={
            "Authorization": f"Bearer {config['api_token']}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
            **({"Content-Type": "application/json"} if body is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise AgentError(f"Worker request failed: {exc}") from exc
    if not isinstance(result, dict):
        raise AgentError("Worker returned an invalid response.")
    return result


def poll(config: dict[str, Any], mode: str) -> dict[str, Any]:
    query = urllib.parse.urlencode({"machine_id": config["machine_id"], "mode": mode})
    result = request_json(config, f"/api/poll?{query}")
    if result.get("desired_state") not in DESIRED_STATES:
        raise AgentError("Worker returned an unsupported desired_state.")
    return result


def acknowledge(config: dict[str, Any], state: str, note: str) -> None:
    request_json(
        config,
        "/api/ack",
        method="POST",
        payload={"machine_id": config["machine_id"], "actual_state": state, "note": note},
    )


def retry_poll(config: dict[str, Any], mode: str) -> dict[str, Any] | None:
    attempts = max(1, int(config.get("network_retry_count", 6)))
    retry_delay = max(1, int(config.get("network_retry_delay_sec", 5)))
    for attempt in range(1, attempts + 1):
        try:
            return poll(config, mode)
        except AgentError as exc:
            logging.warning("Poll attempt %d/%d failed: %s", attempt, attempts, exc)
            if attempt < attempts:
                time.sleep(retry_delay)
    return None


def sleep_if_still_requested(config: dict[str, Any], state: str, delay: int) -> bool:
    logging.info("Received %s; waiting %d seconds before final check.", state, delay)
    time.sleep(delay)
    try:
        latest = poll(config, "daemon")
    except AgentError as exc:
        logging.error("Final state check failed; leaving the computer awake: %s", exc)
        return False
    if latest["desired_state"] != state:
        logging.info("Sleep cancelled; desired_state changed to %s.", latest["desired_state"])
        return False
    return True


def enter_power_state(state: str) -> None:
    if platform.system() != "Windows":
        raise AgentError("Sleep and Hibernate commands are supported only on Windows.")

    if state == "HIBERNATE":
        result = subprocess.run(
            ["shutdown.exe", "/h"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            details = result.stderr.strip() or result.stdout.strip()
            raise AgentError(f"shutdown.exe /h failed ({result.returncode}): {details}")
        return

    if state == "SLEEP":
        powrprof = ctypes.WinDLL("powrprof.dll")
        suspend = powrprof.SetSuspendState
        suspend.argtypes = (ctypes.c_ubyte, ctypes.c_ubyte, ctypes.c_ubyte)
        suspend.restype = ctypes.c_ubyte
        if not suspend(0, 0, 0):
            raise AgentError("Windows SetSuspendState failed to enter Sleep.")
        return

    raise AgentError(f"Unsupported power state: {state}")


def handle_command(
    config: dict[str, Any],
    result: dict[str, Any],
    *,
    acknowledge_wake: bool = True,
) -> None:
    state = result["desired_state"]
    if state == "WAKE":
        if acknowledge_wake:
            acknowledge(config, "ONLINE", "Agent is online; desired state is WAKE.")
        return

    delay = max(5, min(3600, int(result.get(
        "sleep_delay_sec", config.get("default_sleep_delay_sec", 15)
    ))))
    if not sleep_if_still_requested(config, state, delay):
        return

    actual_state = "SLEEPING" if state == "SLEEP" else "HIBERNATING"
    acknowledge(config, actual_state, f"Entering {state.lower()}.")
    logging.info("Entering %s.", state)
    try:
        enter_power_state(state)
    except AgentError as exc:
        logging.error("Power operation failed: %s", exc)
        try:
            acknowledge(config, "ONLINE", f"Power operation failed: {exc}"[:500])
        except AgentError:
            logging.exception("Could not report power operation failure.")


def run_wake_check(config: dict[str, Any]) -> int:
    logging.info("Wake-check started.")
    time.sleep(3)
    result = retry_poll(config, "wake-check")
    if result is None:
        logging.error("Worker unavailable after retries; leaving the computer awake.")
        return 1
    try:
        handle_command(config, result)
    except AgentError:
        logging.exception("Wake-check failed; leaving the computer awake.")
        return 1
    logging.info("Wake-check completed.")
    return 0


def run_daemon(config: dict[str, Any]) -> int:
    interval = max(5, int(config.get("poll_interval_sec", 8)))
    logging.info("Daemon started; polling every %d seconds.", interval)
    wake_acknowledged = False
    while True:
        result = retry_poll(config, "daemon")
        if result is not None:
            try:
                if result["desired_state"] == "WAKE":
                    if not wake_acknowledged:
                        handle_command(config, result)
                        wake_acknowledged = True
                else:
                    wake_acknowledged = False
                    handle_command(config, result)
            except AgentError:
                logging.exception("Command handling failed; the daemon will continue.")
        time.sleep(interval)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("daemon", "wake-check"), required=True)
    args = parser.parse_args()

    try:
        config = load_config()
        setup_logging(config)
    except AgentError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    logging.info("Agent starting in %s mode for %s.", args.mode, config["machine_id"])
    try:
        return run_daemon(config) if args.mode == "daemon" else run_wake_check(config)
    except KeyboardInterrupt:
        logging.info("Agent stopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
