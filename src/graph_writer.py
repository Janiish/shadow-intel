"""
Neo4j Graph Database writer for persisting Threat Intelligence knowledge graphs.
Executes idempotent Cypher MERGE transactions to link actors, malware, CVEs, IPs, and victims.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from dotenv import load_dotenv

from src.schemas import ThreatIntelReport

# Load environment variables from .env file if present
load_dotenv()

logger = logging.getLogger(__name__)

# Attempt to load neo4j driver
try:
    from neo4j import GraphDatabase, Driver
    HAS_NEO4J = True
except ImportError:
    GraphDatabase = None  # type: ignore[assignment]
    Driver = None  # type: ignore[assignment]
    HAS_NEO4J = False


class Neo4jThreatWriter:
    """
    Manages connections and idempotent graph schema ingestion into Neo4j
    for CTI intelligence reports.
    """

    def __init__(
        self,
        uri: str | None = None,
        username: str | None = None,
        password: str | None = None,
        driver: Any | None = None,
    ) -> None:
        """
        Initialize Neo4j connection driver.

        Args:
            uri: Neo4j Bolt/Neo4j URI (defaults to NEO4J_URI environment variable).
            username: Username (defaults to NEO4J_USERNAME or NEO4J_USER).
            password: Password (defaults to NEO4J_PASSWORD).
            driver: Optional pre-existing neo4j.Driver instance (useful for testing).
        """
        self.uri = uri or os.getenv("NEO4J_URI", "bolt://localhost:7687")
        self.username = username or os.getenv("NEO4J_USERNAME") or os.getenv("NEO4J_USER", "neo4j")
        self.password = password or os.getenv("NEO4J_PASSWORD")

        self._driver: Any = driver
        self._is_available: bool = False

        if self._driver is not None:
            self._is_available = True
        elif HAS_NEO4J and self.password:
            self._connect()
        else:
            logger.info(
                "Neo4j credentials not configured or neo4j package unavailable. "
                "Graph persistence will be disabled gracefully."
            )

    def _connect(self) -> None:
        """Establish connection with Neo4j cluster/instance."""
        try:
            auth = (self.username, self.password) if self.password else None
            self._driver = GraphDatabase.driver(self.uri, auth=auth)
            self._driver.verify_connectivity()
            self._is_available = True
            logger.info("Successfully connected to Neo4j graph database at %s.", self.uri)
        except Exception as exc:
            logger.warning("Could not connect to Neo4j at %s: %s", self.uri, exc)
            self._is_available = False
            self._driver = None

    @property
    def is_connected(self) -> bool:
        """Check if active Neo4j driver connection is established."""
        return self._is_available and self._driver is not None

    def insert_threat_report(self, report: ThreatIntelReport) -> bool:
        """
        Insert extracted CTI entities and relationships into Neo4j graph using Cypher MERGE.

        Relationships created:
            (Actor:ThreatActor)-[:USES]->(Malware:Malware)
            (Malware)-[:EXPLOITS]->(Vulnerability:Vulnerability)
            (Malware)-[:BEACONS_TO]->(IP:IPAddress)
            (Actor)-[:TARGETS]->(Target:TargetOrg)
            (Actor)-[:USES_WALLET]->(Wallet:CryptoWallet)
            (Actor)-[:USES_UPI]->(UPI:UPIAddress)

        Args:
            report: Validated ThreatIntelReport.

        Returns:
            bool: True if persisted successfully, False if skipped/failed.
        """
        if not self.is_connected:
            logger.warning(
                "Skipping Neo4j ingestion: No active Neo4j connection established."
            )
            return False

        try:
            with self._driver.session() as session:
                session.execute_write(self._execute_merge_transactions, report)
            logger.info(
                "Persisted threat report into Neo4j successfully (Actors: %d, Malware: %d, Targets: %d, CVEs: %d).",
                len(report.threat_actors),
                len(report.malware_families),
                len(report.targeted_organizations),
                len(report.cves),
            )
            return True
        except Exception as exc:
            logger.error("Failed to execute Neo4j write transaction: %s", exc)
            return False

    @staticmethod
    def _execute_merge_transactions(tx: Any, report: ThreatIntelReport) -> None:
        """Execute atomic Cypher MERGE queries within a write transaction."""
        # 1. Threat Actors
        for actor in report.threat_actors:
            tx.run(
                "MERGE (a:ThreatActor {name: $name}) "
                "ON CREATE SET a.created_at = datetime(), a.first_seen = $timestamp "
                "ON MATCH SET a.last_seen = $timestamp",
                name=actor,
                timestamp=report.timestamp,
            )

        # 2. Malware Families
        for mal in report.malware_families:
            tx.run(
                "MERGE (m:Malware {name: $name}) "
                "ON CREATE SET m.created_at = datetime()",
                name=mal,
            )

        # 3. Vulnerabilities
        for cve in report.cves:
            tx.run(
                "MERGE (v:Vulnerability {cve: $cve}) "
                "ON CREATE SET v.created_at = datetime()",
                cve=cve,
            )

        # 4. Target Organizations
        for target in report.targeted_organizations:
            tx.run(
                "MERGE (t:TargetOrg {name: $name}) "
                "ON CREATE SET t.created_at = datetime()",
                name=target,
            )

        # 5. IP Addresses
        for ip in report.ip_addresses:
            tx.run(
                "MERGE (i:IPAddress {ip: $ip}) "
                "ON CREATE SET i.created_at = datetime()",
                ip=ip,
            )

        # 6. Crypto Wallets
        for wallet in report.crypto_wallets:
            tx.run(
                "MERGE (w:CryptoWallet {address: $address}) "
                "ON CREATE SET w.currency = $currency, w.created_at = datetime()",
                address=wallet.address,
                currency=wallet.currency,
            )

        # 7. UPI IDs
        for upi in report.upi_ids:
            tx.run(
                "MERGE (u:UPIAddress {upi_id: $upi_id}) "
                "ON CREATE SET u.created_at = datetime()",
                upi_id=upi,
            )

        # --- Relationships ---

        # (Actor)-[:USES]->(Malware)
        for actor in report.threat_actors:
            for mal in report.malware_families:
                tx.run(
                    "MATCH (a:ThreatActor {name: $actor}), (m:Malware {name: $malware}) "
                    "MERGE (a)-[r:USES]->(m) "
                    "ON CREATE SET r.created_at = datetime()",
                    actor=actor,
                    malware=mal,
                )

        # (Malware)-[:EXPLOITS]->(Vulnerability)
        for mal in report.malware_families:
            for cve in report.cves:
                tx.run(
                    "MATCH (m:Malware {name: $malware}), (v:Vulnerability {cve: $cve}) "
                    "MERGE (m)-[r:EXPLOITS]->(v) "
                    "ON CREATE SET r.created_at = datetime()",
                    malware=mal,
                    cve=cve,
                )

        # (Malware)-[:BEACONS_TO]->(IP)
        for mal in report.malware_families:
            for ip in report.ip_addresses:
                tx.run(
                    "MATCH (m:Malware {name: $malware}), (i:IPAddress {ip: $ip}) "
                    "MERGE (m)-[r:BEACONS_TO]->(i) "
                    "ON CREATE SET r.created_at = datetime()",
                    malware=mal,
                    ip=ip,
                )

        # (Actor)-[:TARGETS]->(TargetOrg)
        for actor in report.threat_actors:
            for target in report.targeted_organizations:
                tx.run(
                    "MATCH (a:ThreatActor {name: $actor}), (t:TargetOrg {name: $target}) "
                    "MERGE (a)-[r:TARGETS]->(t) "
                    "ON CREATE SET r.created_at = datetime()",
                    actor=actor,
                    target=target,
                )

        # (Actor)-[:USES_WALLET]->(CryptoWallet)
        for actor in report.threat_actors:
            for wallet in report.crypto_wallets:
                tx.run(
                    "MATCH (a:ThreatActor {name: $actor}), (w:CryptoWallet {address: $address}) "
                    "MERGE (a)-[r:USES_WALLET]->(w) "
                    "ON CREATE SET r.created_at = datetime()",
                    actor=actor,
                    address=wallet.address,
                )

        # (Actor)-[:USES_UPI]->(UPIAddress)
        for actor in report.threat_actors:
            for upi in report.upi_ids:
                tx.run(
                    "MATCH (a:ThreatActor {name: $actor}), (u:UPIAddress {upi_id: $upi_id}) "
                    "MERGE (a)-[r:USES_UPI]->(u) "
                    "ON CREATE SET r.created_at = datetime()",
                    actor=actor,
                    upi_id=upi,
                )

    def close(self) -> None:
        """Close driver connection."""
        if self._driver is not None:
            try:
                self._driver.close()
            except Exception:
                pass
            self._driver = None
            self._is_available = False
