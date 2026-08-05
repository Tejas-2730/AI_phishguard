"""Tests for the Task Marketplace."""

from __future__ import annotations

import time

import pytest
from src.services.enterprise_soc.multi_agent.task_marketplace import (
    TaskMarketplace, MarketplaceTask, TaskPriority,
)


class TestTaskMarketplace:
    """Test the TaskMarketplace."""

    def setup_method(self):
        self.marketplace = TaskMarketplace()

    def test_submit_task(self):
        """Test submitting a task to the marketplace."""
        task = MarketplaceTask(
            task_id="task-1",
            title="Investigate domain",
            capability="investigation",
            priority=TaskPriority.HIGH,
        )
        self.marketplace.submit_task(task)
        assert task.task_id in self.marketplace._tasks
        assert self.marketplace._tasks[task.task_id].status == "pending"

    def test_lease_task(self):
        """Test leasing a task from the marketplace."""
        task = MarketplaceTask(task_id="lease-1", title="Lease test", capability="investigation", priority=TaskPriority.HIGH)
        self.marketplace.submit_task(task)
        leased = self.marketplace.lease_task("investigation", "agent-1")
        assert leased is not None
        assert leased.task_id == "lease-1"
        assert leased.status == "leased"

    def test_complete_task(self):
        """Test completing a leased task."""
        task = MarketplaceTask(task_id="complete-1", title="Complete test", capability="investigation", priority=TaskPriority.MEDIUM)
        self.marketplace.submit_task(task)
        self.marketplace.lease_task("investigation", "agent-1")
        result = self.marketplace.complete_task("complete-1", {"status": "ok"})
        assert result is True
        assert self.marketplace._tasks["complete-1"].status == "completed"

    def test_fail_task(self):
        """Test failing a task."""
        task = MarketplaceTask(task_id="fail-1", title="Fail test", capability="investigation", priority=TaskPriority.MEDIUM)
        self.marketplace.submit_task(task)
        self.marketplace.lease_task("investigation", "agent-1")
        result = self.marketplace.fail_task("fail-1", "test error")
        assert result is True
        assert self.marketplace._tasks["fail-1"].retry_count == 1

    def test_get_stats(self):
        """Test getting marketplace statistics."""
        tasks = [
            MarketplaceTask(task_id=f"stat-{i}", title=f"Task {i}", capability="investigation", priority=TaskPriority.LOW)
            for i in range(5)
        ]
        for t in tasks:
            self.marketplace.submit_task(t)

        stats = self.marketplace.get_stats()
        assert stats["total_tasks"] == 5
        assert stats["pending"] == 5

    def test_priority_ordering(self):
        """Test that higher priority tasks are leased first."""
        low = MarketplaceTask(task_id="low", title="Low priority", capability="investigation", priority=TaskPriority.LOW)
        high = MarketplaceTask(task_id="high", title="High priority", capability="investigation", priority=TaskPriority.CRITICAL)
        self.marketplace.submit_task(low)
        self.marketplace.submit_task(high)
        leased = self.marketplace.lease_task("investigation", "agent-1")
        assert leased is not None
        assert leased.task_id == "high"  # Highest priority first

    def test_dead_letter_queue(self):
        """Test that repeatedly failed tasks go to dead letter queue."""
        task = MarketplaceTask(task_id="dlq-1", title="DLQ test", capability="investigation", priority=TaskPriority.MEDIUM, max_retries=1)
        self.marketplace.submit_task(task)
        self.marketplace.lease_task("investigation", "agent-1")
        self.marketplace.fail_task("dlq-1", "test error")
        # After max retries, task goes to dead letter
        stats = self.marketplace.get_stats()
        assert stats["dead_letter"] >= 1

    def test_get_tasks_by_status(self):
        """Test filtering tasks by status."""
        task = MarketplaceTask(task_id="filter-1", title="Filter test", capability="investigation", priority=TaskPriority.MEDIUM)
        self.marketplace.submit_task(task)
        pending = self.marketplace.get_tasks_by_status("pending")
        assert len(pending) == 1
        completed = self.marketplace.get_tasks_by_status("completed")
        assert len(completed) == 0

    def test_release_expired_leases(self):
        """Test releasing expired leases."""
        task = MarketplaceTask(task_id="expire-1", title="Expire test", capability="investigation", priority=TaskPriority.MEDIUM)
        self.marketplace.submit_task(task)
        leased = self.marketplace.lease_task("investigation", "agent-1", lease_seconds=0)  # Immediate expiry
        time.sleep(0.01)
        released = self.marketplace.release_expired_leases()
        assert released >= 1
