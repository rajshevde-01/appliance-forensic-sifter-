import click
import yaml
import sys
from .core import LogProcessor
from .reporter import ReportGenerator

@click.command()
@click.option('--logs', required=True, help='Path to the log file to analyze.')
@click.option('--config', default='config.example.yaml', help='Path to signature config.')
@click.option('--output', default='triage_report.json', help='Output file path.')
def main(logs, config, output):
    """Appliance Forensic Sifter CLI"""
    click.echo(f"[*] Loading configuration from {config}...")
    try:
        with open(config, 'r') as f:
            cfg = yaml.safe_load(f)
    except Exception as e:
        click.echo(f"[!] Error loading config: {e}")
        sys.exit(1)

    click.echo(f"[*] Analyzing logs: {logs}...")
    processor = LogProcessor(cfg['signatures'])
    findings = processor.scan_file(logs)

    click.echo(f"[*] Analysis complete. Found {len(findings)} potential threats.")
    reporter = ReportGenerator(findings)
    if output.endswith('.json'):
        reporter.to_json(output)
    else:
        reporter.to_markdown(output)
    click.echo(f"[+] Report saved to {output}")

if __name__ == '__main__':
    main()