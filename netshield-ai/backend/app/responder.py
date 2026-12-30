"""Safe Response Management Module for NetShield AI.

Enforces simulation mode by default, protects localhost/loopback/gateway IPs,
requires explicit administrator confirmation for non-simulated actions, and
records every action in the audit log.
"""

import ipaddress
from sqlalchemy.orm import Session

from .config import settings
from .models import Alert, ResponseAction, WatchlistEntry


def is_protected_ip(ip_str: str) -> bool:
    """Return True if IP is loopback, unspecified, link-local, or in protected_ips."""
    if ip_str in settings.protected_ips:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast
    except ValueError:
        return True  # Reject invalid IP strings safely


def acknowledge_alert(db: Session, alert_id: int, analyst: str) -> Alert:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise LookupError(f"Alert {alert_id} not found")

    alert.acknowledged = True
    alert.acknowledged_by = analyst
    db.add(
        ResponseAction(
            action_type="ALERT_ACKNOWLEDGED",
            target_ip=alert.src_ip,
            alert_id=alert.id,
            simulated=False,
            status="COMPLETED",
            details=f"Alert #{alert.id} acknowledged by {analyst}",
            performed_by=analyst,
        )
    )
    db.commit()
    db.refresh(alert)
    return alert


def add_to_watchlist(db: Session, ip_address: str, reason: str, analyst: str) -> WatchlistEntry:
    if is_protected_ip(ip_address):
        raise ValueError(f"Cannot watchlist protected or invalid IP: {ip_address}")

    existing = db.query(WatchlistEntry).filter(WatchlistEntry.ip_address == ip_address).first()
    if existing:
        existing.active = True
        existing.reason = reason
        existing.added_by = analyst
        entry = existing
    else:
        entry = WatchlistEntry(ip_address=ip_address, reason=reason, added_by=analyst, active=True)
        db.add(entry)

    db.add(
        ResponseAction(
            action_type="WATCHLIST_ADD",
            target_ip=ip_address,
            simulated=False,
            status="ACTIVE",
            details=f"Added {ip_address} to temporary watchlist: {reason}",
            performed_by=analyst,
        )
    )
    db.commit()
    db.refresh(entry)
    return entry


def simulate_or_execute_block(
    db: Session,
    ip_address: str,
    reason: str,
    analyst: str,
    alert_id: int | None = None,
    admin_confirmed: bool = False,
) -> ResponseAction:
    """Simulate blocking an IP by default; never touch firewall without admin confirmation."""
    if is_protected_ip(ip_address):
        action = ResponseAction(
            action_type="BLOCK_REJECTED",
            target_ip=ip_address,
            alert_id=alert_id,
            simulated=True,
            status="REJECTED",
            details=f"Safety guard blocked action against protected/loopback IP {ip_address}",
            performed_by=analyst,
        )
        db.add(action)
        db.commit()
        db.refresh(action)
        raise ValueError(f"Protected IP {ip_address} cannot be blocked")

    # Simulation mode is default; live firewall changes require explicit opt-in AND confirmation
    if settings.simulation_mode or not admin_confirmed:
        action = ResponseAction(
            action_type="SIMULATED_BLOCK",
            target_ip=ip_address,
            alert_id=alert_id,
            simulated=True,
            status="SIMULATED",
            details=(
                f"[SIMULATION MODE] Would block {ip_address} ({reason}). "
                "No host firewall rules were modified."
            ),
            performed_by=analyst,
        )
    else:
        # Even when confirmed, we record an authorized pending command rather than mutating host OS blindly
        action = ResponseAction(
            action_type="AUTHORIZED_BLOCK_APPROVED",
            target_ip=ip_address,
            alert_id=alert_id,
            simulated=False,
            status="APPROVED_PENDING_ENFORCEMENT",
            details=f"Administrator {analyst} confirmed block request for {ip_address}: {reason}",
            performed_by=analyst,
        )

    db.add(action)
    db.commit()
    db.refresh(action)
    return action
