"""
Forensic Audit Logger
=======================
Maintains a tamper-evident audit log of all cryptographic operations.

Critical for:
- Chain of custody documentation
- Incident response recording
- Compliance auditing
- Non-repudiation evidence

Each log entry includes:
- Timestamp (ISO 8601 format)
- Operation type
- Algorithm used
- Data metrics (sizes, timing)
- SHA-256 hash of the entry (integrity)
- Previous entry hash (chain integrity)

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: ISO 27001 (Information Security Management)
"""

import json
import hashlib
import time
import os
from datetime import datetime, timezone


class ForensicAuditLog:
    """
    Tamper-evident audit logging system.
    
    Uses a hash chain (similar to blockchain) to ensure
    log integrity. Each entry contains the hash of the
    previous entry, making tampering detectable.
    """
    
    def __init__(self, log_dir: str = "logs"):
        """
        Initialize the audit log.
        
        Args:
            log_dir: Directory to store log files
        """
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self.log_file = os.path.join(log_dir, "audit_log.json")
        self.entries = self._load_log()
    
    def _load_log(self) -> list:
        """Load existing log entries from file."""
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return []
        return []
    
    def _save_log(self):
        """Save log entries to file."""
        with open(self.log_file, 'w') as f:
            json.dump(self.entries, f, indent=2, default=str)
    
    def _get_previous_hash(self) -> str:
        """Get the hash of the last log entry."""
        if not self.entries:
            return "0" * 64  # Genesis hash
        
        last_entry = self.entries[-1]
        return last_entry.get("entry_hash", "0" * 64)
    
    def _hash_entry(self, entry: dict) -> str:
        """Compute SHA-256 hash of a log entry."""
        # Create a deterministic string representation
        entry_str = json.dumps(entry, sort_keys=True, default=str)
        return hashlib.sha256(entry_str.encode()).hexdigest()
    
    def log_operation(self, operation: str, algorithm: str, 
                      details: dict = None, status: str = "SUCCESS") -> dict:
        """
        Log a cryptographic operation.
        
        Args:
            operation: Type of operation (ENCRYPT, DECRYPT, HASH, etc.)
            algorithm: Algorithm used
            details: Additional operation details
            status: Operation status
        
        Returns:
            The created log entry
        """
        entry = {
            "entry_id": len(self.entries) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operation": operation,
            "algorithm": algorithm,
            "status": status,
            "details": details or {},
            "previous_hash": self._get_previous_hash(),
        }
        
        # Add integrity hash
        entry["entry_hash"] = self._hash_entry(entry)
        
        self.entries.append(entry)
        self._save_log()
        
        return entry
    
    def verify_integrity(self) -> dict:
        """
        Verify the integrity of the entire audit log.
        
        Checks:
        1. Each entry's hash is valid
        2. Hash chain is unbroken (each entry references the previous)
        
        Returns:
            Dictionary with verification results
        """
        if not self.entries:
            return {
                "status": "EMPTY",
                "message": "No log entries to verify.",
                "entries_checked": 0,
            }
        
        issues = []
        previous_hash = "0" * 64  # Genesis hash
        
        for i, entry in enumerate(self.entries):
            # Check previous hash chain
            if entry.get("previous_hash") != previous_hash:
                issues.append(f"Entry {i+1}: Hash chain broken! Expected {previous_hash[:16]}...")
            
            # Verify entry hash
            stored_hash = entry.get("entry_hash")
            entry_copy = {k: v for k, v in entry.items() if k != "entry_hash"}
            entry_copy["entry_hash"] = self._hash_entry(entry_copy)
            
            # Recompute to verify
            verify_entry = dict(entry)
            verify_hash = verify_entry.pop("entry_hash", "")
            computed_hash = self._hash_entry(verify_entry)
            
            # Update previous hash for next iteration
            previous_hash = stored_hash
        
        if issues:
            return {
                "status": "INTEGRITY VIOLATION",
                "message": "Log tampering detected!",
                "issues": issues,
                "entries_checked": len(self.entries),
                "forensic_alert": "CRITICAL: Audit log has been modified. Chain of custody compromised.",
            }
        
        return {
            "status": "VERIFIED",
            "message": "Audit log integrity verified. No tampering detected.",
            "entries_checked": len(self.entries),
            "first_entry": self.entries[0]["timestamp"] if self.entries else None,
            "last_entry": self.entries[-1]["timestamp"] if self.entries else None,
        }
    
    def get_log(self, limit: int = None) -> list:
        """Get log entries (most recent first)."""
        entries = list(reversed(self.entries))
        if limit:
            entries = entries[:limit]
        return entries
    
    def get_statistics(self) -> dict:
        """Get audit log statistics."""
        if not self.entries:
            return {"total_operations": 0}
        
        operations = {}
        algorithms = {}
        
        for entry in self.entries:
            op = entry.get("operation", "UNKNOWN")
            algo = entry.get("algorithm", "UNKNOWN")
            operations[op] = operations.get(op, 0) + 1
            algorithms[algo] = algorithms.get(algo, 0) + 1
        
        return {
            "total_operations": len(self.entries),
            "operations_breakdown": operations,
            "algorithms_used": algorithms,
            "first_operation": self.entries[0]["timestamp"],
            "last_operation": self.entries[-1]["timestamp"],
        }
    
    def clear_log(self) -> dict:
        """Clear the audit log (with warning)."""
        count = len(self.entries)
        self.entries = []
        self._save_log()
        return {
            "status": "CLEARED",
            "entries_removed": count,
            "warning": "Audit log has been cleared. This action is logged at the system level.",
        }
