"""
Base Parser Class

Abstract base class for all log parsers.
Defines the common interface and shared functionality.
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Any
from pathlib import Path
import json
from datetime import datetime

from ..utils.logger import get_logger


class BaseParser(ABC):
    """Abstract base class for log parsers."""
    
    def __init__(self, log_file: str, parser_name: str = "BaseParser"):
        """
        Initialize parser.
        
        Args:
            log_file: Path to log file
            parser_name: Name of the parser for logging
        """
        self.log_file = Path(log_file)
        self.parser_name = parser_name
        self.logger = get_logger(f"parsers.{parser_name}")
        self.parsed_entries: List[Dict[str, Any]] = []
        
        if not self.log_file.exists():
            raise FileNotFoundError(f"Log file not found: {log_file}")
    
    @abstractmethod
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a single log line.
        
        Args:
            line: Raw log line
            
        Returns:
            Parsed log entry as dictionary, or None if parsing fails
        """
        pass
    
    def parse(self) -> List[Dict[str, Any]]:
        """
        Parse the entire log file.
        
        Returns:
            List of parsed log entries
        """
        self.logger.info(f"Parsing log file: {self.log_file}")
        self.parsed_entries = []
        
        try:
            with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    try:
                        parsed = self.parse_line(line)
                        if parsed:
                            parsed['_line_number'] = line_num
                            parsed['_raw_log'] = line
                            parsed['_parser'] = self.parser_name
                            parsed['_timestamp_parsed'] = datetime.now().isoformat()
                            self.parsed_entries.append(parsed)
                    except Exception as e:
                        self.logger.warning(
                            f"Failed to parse line {line_num}: {str(e)}"
                        )
                        continue
            
            self.logger.info(
                f"Successfully parsed {len(self.parsed_entries)} entries "
                f"from {self.log_file}"
            )
            return self.parsed_entries
            
        except Exception as e:
            self.logger.error(f"Error reading log file: {str(e)}")
            raise
    
    def get_entries(self) -> List[Dict[str, Any]]:
        """
        Get parsed entries.
        
        Returns:
            List of parsed log entries
        """
        return self.parsed_entries
    
    def filter_entries(self, **criteria) -> List[Dict[str, Any]]:
        """
        Filter parsed entries by criteria.
        
        Args:
            **criteria: Key-value pairs to filter by
            
        Returns:
            Filtered list of entries
        """
        filtered = self.parsed_entries
        
        for key, value in criteria.items():
            filtered = [
                entry for entry in filtered
                if entry.get(key) == value
            ]
        
        return filtered
    
    def export_json(self, output_file: str):
        """
        Export parsed entries to JSON file.
        
        Args:
            output_file: Path to output JSON file
        """
        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, 'w') as f:
            json.dump(self.parsed_entries, f, indent=2)
        
        self.logger.info(f"Exported {len(self.parsed_entries)} entries to {output_file}")
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get basic statistics about parsed logs.
        
        Returns:
            Dictionary with statistics
        """
        return {
            'total_entries': len(self.parsed_entries),
            'parser_name': self.parser_name,
            'log_file': str(self.log_file),
            'parsed_at': datetime.now().isoformat()
        }
    
    def __len__(self) -> int:
        """Return number of parsed entries."""
        return len(self.parsed_entries)
    
    def __repr__(self) -> str:
        """String representation."""
        return (
            f"{self.parser_name}(log_file='{self.log_file}', "
            f"entries={len(self.parsed_entries)})"
        )
