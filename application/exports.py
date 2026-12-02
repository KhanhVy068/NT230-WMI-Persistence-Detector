"""CSV exports; prevent spreadsheet formula interpretation of untrusted text."""
import csv
import io
import json


def cell(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + value
    if isinstance(value, str) and value.startswith(('\t', '\r', '\n')):
        return "'" + value
    return value


def csv_text(rows, fields):
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: cell(row.get(k)) for k in fields})
    return '\ufeff' + stream.getvalue()


def alerts_csv(bundle):
    return csv_text(bundle['report']['alerts'], ['alert_id','subscription_id','computer','namespace','severity','rule_id','reason','evidence','data_status'])


def evaluation_csv(report):
    return csv_text(report['results'], ['subscription_id','label','predicted_alert','outcome','expected_rule_ids','predicted_rule_ids','data_status','normalization_status','detector_status','unanalysed_forms'])
