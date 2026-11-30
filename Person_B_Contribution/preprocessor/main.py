import csv 

from pathlib import Path

from preprocessor.log_reader import read_log_files
from preprocessor.parser import parse_log_line
from preprocessor.aggregator import aggregate_failed_logins
from preprocessor.output_writer import write_jsonl

def run_preprocessor(
        log_file_paths,
        output_path,
        window_minutes=5,
        asset_criticality=None,
        thresholds_by_criticality=None,
        log_year=2026
):
    """Run the complete authentication-log preprocessing pipeline."""

    # Step 1: Read the authentication logs.
    lines_read = 0
    events = []

    for line in read_log_files(log_file_paths):
        lines_read += 1

        # Step 2: Parse each log line.
        event = parse_log_line(line)

        if event is not None:
            events.append(event)

    # Step 3: Aggregate failed authentication events.
    summaries = aggregate_failed_logins(
        events,
        window_minutes=window_minutes,
        asset_criticality=asset_criticality,
        thresholds_by_criticality=thresholds_by_criticality,
        log_year=log_year
    )

    # Step 4: Write the generated summaries to JSONL.
    records_written = write_jsonl(summaries, output_path)

    # Return information about the processing operation.
    return {
        "lines_read": lines_read,
        "structured_events": len(events),
        "failed_login_events": sum(
            event["event"] == "failed_login"
            for event in events
        ),
        "summaries_generated": len(summaries),
        "summaries_written": records_written
    }

def main():

    # Identify the main project directory.
    project_root = Path(__file__).resolve().parent.parent

    # Specify the authentication log.
    input_log = project_root / "sample_data" / "auth.log"

    # Specify where the output should be saved.
    output_file = project_root / "output" / "auth_summaries.jsonl"

    # Temporary sample asset-criticality mapping.
    inventory_path = project_root.parent / "enforcer_api" / "asset_inventory.csv"
    asset_criticality = {}

    with inventory_path.open(encoding="utf-8-sig", newline="") as inventory:
        for row in csv.reader(inventory):
            if not row or row[0].strip().lower() == "hostname":
                continue

            hostname = row[0].strip()
            criticality = row[2].strip().lower()
            asset_criticality[hostname] = criticality
    # Execute the preprocessing pipeline.
    results = run_preprocessor(
        log_file_paths=[input_log],
        output_path=output_file,
        window_minutes=5,
        asset_criticality=asset_criticality
    )

    # Display the processing results.
    print("\nCOM732 Authentication Log Preprocessor")
    print("--------------------------------------")
    print(f"Lines read: {results['lines_read']}")
    print(f"Structured events: {results['structured_events']}")
    print(f"Failed login events: {results['failed_login_events']}")
    print(f"Summaries generated: {results['summaries_generated']}")
    print(f"Summaries written: {results['summaries_written']}")
    print(f"\nOutput saved to: {output_file}")


if __name__ == "__main__":
    main()
