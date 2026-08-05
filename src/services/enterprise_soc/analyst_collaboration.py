"""
PhishGuard AI – Analyst Collaboration
=======================================
Part 5: Support shared investigations, comments, bookmarks,
evidence annotations, pinned entities, saved graph views,
saved searches, and investigation history.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class AnalystComment:
    """A comment on a case or investigation."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    case_id: str = ""
    content: str = ""
    author: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    parent_id: Optional[str] = None  # For threaded replies
    mentions: List[str] = field(default_factory=list)  # @mentioned analysts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "content": self.content[:200],
            "author": self.author,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "parent_id": self.parent_id,
            "mentions": self.mentions,
        }


@dataclass
class Bookmark:
    """A bookmark for quick access to entities."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    analyst: str = ""
    entity_type: str = ""  # domain, ioc, case, actor, campaign
    entity_id: str = ""
    entity_name: str = ""
    label: str = ""
    tags: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "analyst": self.analyst,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "entity_name": self.entity_name,
            "label": self.label,
            "tags": self.tags,
            "created_at": self.created_at,
        }


@dataclass
class Annotation:
    """An annotation on an entity or evidence."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    analyst: str = ""
    target_type: str = ""  # ioc, evidence, domain, case
    target_id: str = ""
    content: str = ""
    tags: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "analyst": self.analyst,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "content": self.content[:200],
            "tags": self.tags,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class SavedSearch:
    """A saved search configuration."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    analyst: str = ""
    name: str = ""
    query: str = ""
    query_type: str = "ioc"
    filters: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_run: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "analyst": self.analyst,
            "name": self.name,
            "query": self.query,
            "query_type": self.query_type,
            "filters": self.filters,
            "created_at": self.created_at,
            "last_run": self.last_run,
        }


@dataclass
class InvestigationSession:
    """An analyst's investigation session tracking history."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    analyst: str = ""
    case_id: Optional[str] = None
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_active: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    viewed_entities: List[str] = field(default_factory=list)
    searches_performed: List[str] = field(default_factory=list)
    notes_added: int = 0
    is_active: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "analyst": self.analyst,
            "case_id": self.case_id,
            "started_at": self.started_at,
            "last_active": self.last_active,
            "duration_minutes": round(
                (datetime.now(timezone.utc) - datetime.fromisoformat(self.started_at)).total_seconds() / 60, 1
            ),
            "entities_viewed": len(self.viewed_entities),
            "searches_performed": len(self.searches_performed),
            "notes_added": self.notes_added,
            "is_active": self.is_active,
        }


class AnalystCollaborationEngine:
    """
    Analyst Collaboration Engine — enables teams to work together
    on investigations with shared state, comments, bookmarks, and more.
    """

    def __init__(self) -> None:
        self._comments: Dict[str, AnalystComment] = {}
        self._bookmarks: Dict[str, Bookmark] = {}
        self._annotations: Dict[str, Annotation] = {}
        self._saved_searches: Dict[str, SavedSearch] = {}
        self._sessions: Dict[str, InvestigationSession] = {}
        self._case_comments: Dict[str, Set[str]] = defaultdict(set)
        self._analyst_bookmarks: Dict[str, Set[str]] = defaultdict(set)
        self._entity_annotations: Dict[str, Set[str]] = defaultdict(set)

    # ── Comments ────────────────────────────────────────────────

    def add_comment(
        self, case_id: str, content: str, author: str = "",
        parent_id: Optional[str] = None,
    ) -> AnalystComment:
        comment = AnalystComment(
            case_id=case_id, content=content, author=author, parent_id=parent_id,
        )
        # Detect @mentions
        for word in content.split():
            if word.startswith("@"):
                comment.mentions.append(word[1:])

        self._comments[comment.id] = comment
        self._case_comments[case_id].add(comment.id)
        return comment

    def get_case_comments(self, case_id: str) -> List[AnalystComment]:
        ids = self._case_comments.get(case_id, set())
        return [self._comments[cid] for cid in ids if cid in self._comments]

    def update_comment(self, comment_id: str, content: str) -> Optional[AnalystComment]:
        comment = self._comments.get(comment_id)
        if not comment:
            return None
        comment.content = content
        comment.updated_at = datetime.now(timezone.utc).isoformat()
        return comment

    def delete_comment(self, comment_id: str) -> bool:
        comment = self._comments.pop(comment_id, None)
        if not comment:
            return False
        self._case_comments.get(comment.case_id, set()).discard(comment_id)
        return True

    # ── Bookmarks ───────────────────────────────────────────────

    def add_bookmark(
        self, analyst: str, entity_type: str, entity_id: str,
        entity_name: str = "", label: str = "", tags: Optional[List[str]] = None,
    ) -> Bookmark:
        bookmark = Bookmark(
            analyst=analyst, entity_type=entity_type, entity_id=entity_id,
            entity_name=entity_name, label=label or entity_name,
            tags=tags or [],
        )
        self._bookmarks[bookmark.id] = bookmark
        self._analyst_bookmarks[analyst].add(bookmark.id)
        return bookmark

    def get_analyst_bookmarks(self, analyst: str) -> List[Bookmark]:
        ids = self._analyst_bookmarks.get(analyst, set())
        return [self._bookmarks[bk] for bk in ids if bk in self._bookmarks]

    def remove_bookmark(self, bookmark_id: str) -> bool:
        bookmark = self._bookmarks.pop(bookmark_id, None)
        if not bookmark:
            return False
        self._analyst_bookmarks.get(bookmark.analyst, set()).discard(bookmark_id)
        return True

    # ── Annotations ─────────────────────────────────────────────

    def add_annotation(
        self, analyst: str, target_type: str, target_id: str,
        content: str, tags: Optional[List[str]] = None,
    ) -> Annotation:
        annotation = Annotation(
            analyst=analyst, target_type=target_type,
            target_id=target_id, content=content, tags=tags or [],
        )
        self._annotations[annotation.id] = annotation
        self._entity_annotations[target_id].add(annotation.id)
        return annotation

    def get_entity_annotations(self, target_id: str) -> List[Annotation]:
        ids = self._entity_annotations.get(target_id, set())
        return [self._annotations[a] for a in ids if a in self._annotations]

    def update_annotation(self, annotation_id: str, content: str) -> Optional[Annotation]:
        ann = self._annotations.get(annotation_id)
        if not ann:
            return None
        ann.content = content
        ann.updated_at = datetime.now(timezone.utc).isoformat()
        return ann

    # ── Saved Searches ──────────────────────────────────────────

    def save_search(
        self, analyst: str, name: str, query: str,
        query_type: str = "ioc", filters: Optional[Dict[str, Any]] = None,
    ) -> SavedSearch:
        s = SavedSearch(
            analyst=analyst, name=name, query=query,
            query_type=query_type, filters=filters or {},
        )
        self._saved_searches[s.id] = s
        return s

    def get_analyst_saved_searches(self, analyst: str) -> List[SavedSearch]:
        return [s for s in self._saved_searches.values() if s.analyst == analyst]

    def delete_saved_search(self, search_id: str) -> bool:
        return self._saved_searches.pop(search_id, None) is not None

    # ── Investigation Sessions ──────────────────────────────────

    def start_session(self, analyst: str, case_id: Optional[str] = None) -> InvestigationSession:
        session = InvestigationSession(analyst=analyst, case_id=case_id)
        self._sessions[session.id] = session
        return session

    def update_session_activity(self, session_id: str) -> Optional[InvestigationSession]:
        session = self._sessions.get(session_id)
        if session:
            session.last_active = datetime.now(timezone.utc).isoformat()
        return session

    def end_session(self, session_id: str) -> Optional[InvestigationSession]:
        session = self._sessions.get(session_id)
        if session:
            session.is_active = False
        return session

    def get_analyst_active_sessions(self, analyst: str) -> List[InvestigationSession]:
        return [
            s for s in self._sessions.values()
            if s.analyst == analyst and s.is_active
        ]

    def get_case_collaborators(self, case_id: str) -> List[str]:
        """Get unique analysts who have contributed to a case."""
        analysts: Set[str] = set()
        for comment in self._comments.values():
            if comment.case_id == case_id:
                analysts.add(comment.author)
        for session in self._sessions.values():
            if session.case_id == case_id:
                analysts.add(session.analyst)
        return list(analysts)

    def get_analyst_activity_summary(self, analyst: str) -> Dict[str, Any]:
        """Get a summary of an analyst's activities."""
        return {
            "analyst": analyst,
            "bookmarks": len(self._analyst_bookmarks.get(analyst, set())),
            "saved_searches": sum(1 for s in self._saved_searches.values() if s.analyst == analyst),
            "comments": sum(1 for c in self._comments.values() if c.author == analyst),
            "annotations": sum(1 for a in self._annotations.values() if a.analyst == analyst),
            "active_sessions": len(self.get_analyst_active_sessions(analyst)),
        }
