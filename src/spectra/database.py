import json
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Integer, String, Text, create_engine
from sqlalchemy.orm import Session, declarative_base
from .config import settings

Base = declarative_base()


class InvestigationRecord(Base):
    __tablename__ = "investigations"
    id = Column(Integer, primary_key=True)
    target = Column(String, nullable=False, index=True)
    report_json = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


engine = create_engine(f"sqlite:///{settings.db_path}", connect_args={"check_same_thread": False})
Base.metadata.create_all(engine)


def save_investigation(target: str, report: dict) -> int:
    with Session(engine) as session:
        record = InvestigationRecord(target=target, report_json=json.dumps(report))
        session.add(record)
        session.commit()
        session.refresh(record)
        return record.id


def list_investigations(limit: int = 50) -> list[dict]:
    with Session(engine) as session:
        rows = session.query(InvestigationRecord).order_by(InvestigationRecord.id.desc()).limit(limit).all()
        return [{"id": r.id, "target": r.target, "created_at": r.created_at.isoformat()} for r in rows]


def get_investigation(investigation_id: int) -> dict | None:
    with Session(engine) as session:
        row = session.get(InvestigationRecord, investigation_id)
        return json.loads(row.report_json) if row else None
