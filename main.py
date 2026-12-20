import vt
import os
import sys
from dotenv import load_dotenv
import argparse
import pathlib
import hashlib
import logging
import json
import ipaddress
import copy
import matplotlib.pyplot as plt


def sha256(file_path: pathlib.Path) -> str:
    with file_path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


# vt usage
# file = client.get_object(f"/files/{hash}")
# analysis = client.scan_file(f, wait_for_completion=True)
# url = client.get_object(f"/urls/{url_id}")
# url_id = vt.url_id(url_str)
# analysis = client.scan_url(url, wait_for_completion=True)


def block_ip(ip):
    # TODO: actual blocking
    logger.info(f"IP {ip} (был бы) заблокирован.")
    global blocked_ips
    blocked_ips.append(ip)


def vt_get_report(
    vt_client: vt.Client,
    target: str | pathlib.Path,
    target_type: str = "ip",
    attempt_scan: bool = False,
) -> dict | None:
    try:
        try:
            logger.info(f"Проверка на VirusTotal: {target}")
            if isinstance(target, pathlib.Path):
                target_type = "file"
            target_name = target
            match target_type:
                case "url":
                    target = vt.url_id(target)
                case "file_path":
                    target = sha256(target)
                case _:
                    pass
            match target_type:
                case "ip":
                    target_path = f"/ip_addresses/{target}"
                case "url" | "url_id":
                    target_path = f"/urls/{target}"
                case "file_path" | "file_hash":
                    target_path = f"/files/{target}"
                case _:
                    raise NotImplementedError()
            result_obj = vt_client.get_object(target_path)
        except vt.APIError as e:
            if e.code == "NotFoundError":
                try:
                    if attempt_scan:
                        if target_type == "url":
                            result_obj = vt_client.scan_url(
                                target, wait_for_completion=True
                            )
                        elif target_type == "file_path":
                            with target.open("rb") as f:
                                result_obj = vt_client.scan_file(
                                    f, wait_for_completion=True
                                )
                except vt.APIError as e:
                    logger.error("Ошибка API VirusTotal", exc_info=True)
            else:
                logger.error("Ошибка API VirusTotal", exc_info=True)
        if result_obj is not None:
            if result_obj.type == "analysis":
                stats = result_obj.get("stats")
                results = result_obj.get("results")
            else:
                stats = result_obj.get("last_analysis_stats")
                results = result_obj.get("last_analysis_results")
            return {
                "target": target,
                "target_name": target_name,
                "object_type": result_obj.type,
                "id": result_obj.id,
                "stats": stats,
                "results": results,
            }
    except Exception as e:
        logger.error("Ошибка при проверке VirusTotal", exc_info=True)


def vt_check_ips(ip_list: list[str] = [], recheck=True):
    global vt_reports
    if recheck:
        checked_targets = [r["target"] for r in vt_reports]
    vt_reports = []
    checked_targets = []

    try:
        if ip_list:
            with vt.Client(args.__vt_api_key) as vt_client:
                for ip in ip_list:
                    if ip not in checked_targets:
                        vt_reports.append(vt_get_report(vt_client, ip, "ip", False))
                    else:
                        logger.debug(f"IP {ip} уже был проверен.")
        return vt_reports
    except Exception as e:
        logger.error("Ошибка при проверке VirusTotal", exc_info=True)
        return vt_reports


def is_public_ip(ip: str):
    try:
        if ip:
            return ipaddress.ip_address(ip).is_global
        return False
    except ValueError:
        return False


def get_sus_ips(suricata_log_path: pathlib.Path, acceptable_severity: int = 2):
    with suricata_log_path.open("r", encoding="utf-8") as f:
        events = []
        ips = []
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("event_type") != "alert":
                continue
            alert = event.get("alert", {})
            severity = alert.get("severity", 3)
            if severity > acceptable_severity:
                continue
            events.append(event)
            for ip in (event.get("src_ip"), event.get("dest_ip")):
                if is_public_ip(ip):
                    if ip not in ips:
                        ips.append(ip)
        return events, ips


def vt_reports_act(vt_reports, whitelist: list[str] = []):
    blocked_ips = []
    ignored_ips = []
    for report in vt_reports:
        stats = report["stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        target = report["target"]
        block_condition = malicious > 0 or suspicious > 0
        if block_condition:
            if report["target"] not in whitelist:
                block_ip(target)
                if target not in blocked_ips:
                    blocked_ips.append(target)
            else:
                logger.debug(f"Whitelisted {target} not blocked.")
                if target not in ignored_ips:
                    ignored_ips.append(target)
    return blocked_ips, ignored_ips


def routine():
    events, ip_list = get_sus_ips(args.eve_log_path)
    vt_reports = vt_check_ips(ip_list)
    blocked_ips, ignored_ips = vt_reports_act(vt_reports)
    return {
        "events": events,
        "vt_reports": vt_reports,
        "ips_count": len(ip_list),
        "blocked_count": len(blocked_ips),
        "blocked_ips": blocked_ips,
        "ignored_ips": ignored_ips,
    }


if __name__ == "__main__":
    global args
    global logger
    global vt_reports
    global blocked_ips
    blocked_ips = []

    parser = argparse.ArgumentParser()
    parser.add_argument("-v", "--verbose", help="verbose", action="store_true")
    parser.add_argument("--eve-log-path", help="verbose", type=pathlib.Path)
    parser.add_argument("--vt-log-path", help="virustotal log path", type=pathlib.Path)
    parser.add_argument("--report-path", help="report path", type=pathlib.Path)
    parser.add_argument("--image-path", help="image path", type=pathlib.Path)
    parser.add_argument("--vt-api-key", help="virustotal api key", dest="__vt_api_key")

    parser.add_argument(
        "-o", "--output-log-path", help="output log path", type=pathlib.Path
    )

    args = parser.parse_args()
    load_dotenv()
    if args.__vt_api_key is None:
        args.__vt_api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if args.vt_log_path is None:
        args.vt_log_path = pathlib.Path(os.getenv("VIRUSTOTAL_LOG_PATH"))
    if args.eve_log_path is None:
        args.eve_log_path = pathlib.Path(os.getenv("SURICATA_LOG_PATH"))
    if args.output_log_path is None:
        args.output_log_path = pathlib.Path(os.getenv("OUTPUT_LOG_PATH"))
    if args.report_path is None:
        args.report_path = pathlib.Path(os.getenv("REPORT_PATH"))
    if args.image_path is None:
        args.image_path = pathlib.Path(os.getenv("IMAGE_PATH"))

    required = [
        "__vt_api_key",
        "vt_log_path",
        "eve_log_path",
        "output_log_path",
        "report_path",
        "image_path",
    ]
    assert all(getattr(args, name, None) is not None for name in required)

    if not args.eve_log_path.is_file():
        raise RuntimeError("Suricata log path is not a valid file.")
    if args.vt_log_path.is_dir() or str(args.vt_log_path).endswith(("/", "\\")):
        raise IsADirectoryError("Output log path is a directory, must be a file")
    args.vt_log_path.parent.mkdir(parents=True, exist_ok=True)
    args.vt_log_path.touch(exist_ok=True)
    if args.output_log_path.is_dir() or str(args.output_log_path).endswith(("/", "\\")):
        raise IsADirectoryError("Output log path is a directory, must be a file")
    args.output_log_path.parent.mkdir(parents=True, exist_ok=True)
    args.output_log_path.touch(exist_ok=True)
    if args.report_path.is_dir() or str(args.report_path).endswith(("/", "\\")):
        raise IsADirectoryError("Report path is a directory, must be a file")
    args.report_path.parent.mkdir(parents=True, exist_ok=True)
    args.report_path.touch(exist_ok=True)
    if args.image_path.is_dir() or str(args.image_path).endswith(("/", "\\")):
        raise IsADirectoryError("Image result path is a directory, must be a file")
    args.image_path.parent.mkdir(parents=True, exist_ok=True)
    if not args.eve_log_path.is_file():
        raise RuntimeError("Suricata log path is not a valid file.")
    # Logging
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    file_handler = logging.FileHandler(
        filename=os.getenv("OUTPUT_LOG_PATH"), encoding="utf-8"
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    logger.propagate = False
    logger.addHandler(file_handler)
    if args.verbose:
        stdout_handler = logging.StreamHandler(sys.stdout)
        stdout_handler.setLevel(logging.INFO)
        stdout_handler.setFormatter(formatter)
        logger.addHandler(stdout_handler)

    vt_reports = []
    try:
        with args.vt_log_path.open("r", encoding="utf-8") as f:
            vt_reports = [json.loads(line) for line in f if line.strip()]
    except Exception as e:
        logger.error("Ошибка при чтении лога VirusTotal", exc_info=True)

    result = routine()
    print("finished")

    try:
        with args.vt_log_path.open("a", encoding="utf-8") as f:
            for report in result["vt_reports"]:
                f.write(json.dumps(report, ensure_ascii=False, default=str) + "\n")
    except Exception as e:
        logger.error("Ошибка при сохранении лога VirusTotal", exc_info=True)

    try:
        logger.info(f"Сохраняем отчёт в {args.report_path}")
        with args.report_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(result, ensure_ascii=False, default=str) + "\n")
    except Exception as e:
        logger.error("Ошибка при сохранении отчёта", exc_info=True)

    try:
        fig, ax = plt.subplots(figsize=(8, 4), layout="constrained")
        labels = ["Проверено", "Заблокировано"]
        values = [result["ips_count"], result["blocked_count"]]
        fig, ax = plt.subplots()
        bars = ax.bar(labels, values, color=["steelblue", "coral"], width=0.5)
        ax.bar_label(bars, padding=3)
        ax.set_ylabel("Количество")
        ax.set_title("Заблокировано IP адресов")
        logger.info(f"Сохраняем изображение в {args.image_path}")
        fig.savefig(args.image_path, dpi=300, bbox_inches="tight")
    except Exception as e:
        logger.error("Ошибка при создании графика", exc_info=True)
