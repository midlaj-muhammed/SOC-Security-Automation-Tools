#!/usr/bin/env python3
"""
SOC Security Automation - Main Entry Point

Orchestrates the full security automation workflow:
1. Log Collection & Parsing
2. Anomaly Detection
3. Threat Intelligence Enrichment
4. Automated Response
5. Reporting
6. Alerting
"""

import sys
import argparse
from datetime import datetime

from src.detection.anomaly_detector import AnomalyDetector
from src.reporting.report_generator import ReportGenerator
from src.utils.logger import get_logger

logger = get_logger("main")


def main():
    """Main execution flow."""
    parser = argparse.ArgumentParser(description="SOC Security Automation Tool")
    parser.add_argument("--dry-run", action="store_true", help="Run in dry-run mode (no active responses)")
    parser.add_argument("--daily-report", action="store_true", help="Generate daily summary report")
    args = parser.parse_args()
    
    logger.info("Starting SOC Security Automation...")
    start_time = datetime.now()
    
    try:
        # 1. Initialize & Run Detection Engine
        # This handles Parsing -> Detection -> Enrichment -> Response -> Alerting
        detector = AnomalyDetector()
        alerts = detector.run()
        
        # 2. Reporting
        if args.daily_report or True: # Always generate report for demonstration
            logger.info("Generating Daily Security Report...")
            reporter = ReportGenerator()
            report_path = reporter.generate_daily_report(alerts)
            print(f"\n📄 Report generated: {report_path}")
            
        duration = datetime.now() - start_time
        logger.info(f"Automation finished in {duration.total_seconds():.2f} seconds")
        print(f"\n✅ Scan Complete. {len(alerts)} alerts processed.")
        
    except KeyboardInterrupt:
        print("\n⚠️ Operation cancelled by user")
        sys.exit(130)
    except Exception as e:
        logger.critical(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
