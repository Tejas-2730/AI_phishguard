"""Tests for the Multi-Agent Coordinator."""

from __future__ import annotations

import pytest
from src.services.enterprise_soc.multi_agent.coordinator import AgentCoordinator
from src.services.enterprise_soc.multi_agent.task_marketplace import MarketplaceTask


class TestAgentCoordinator:
    """Test the AgentCoordinator."""

    def setup_method(self):
        self.coordinator = AgentCoordinator()

    def test_execute_task_success(self):
        """Test executing a single task through marketplace and coordinator."""
        def runner(task):
            return {"status": "completed", "result": "test"}

        task = MarketplaceTask(
            task_id="test-1",
            title="Test investigation",
            capability="investigation",
        )
        results = self.coordinator.execute_parallel([task], runner)
        assert "test-1" in results
        assert results["test-1"]["status"] == "completed"

    def test_get_stats(self):
        """Test getting coordinator stats."""
        stats = self.coordinator.get_stats()
        assert isinstance(stats, dict)
        assert "running_tasks" in stats
        assert "marketplace" in stats

    def test_cancel_task(self):
        """Test cancelling a task by ID."""
        task = MarketplaceTask(
            task_id="cancel-test", title="Cancellable", capability="investigation",
        )
        # Put the task into running state
        task_id = self.coordinator.marketplace.submit_task(task)
        leased = self.coordinator.marketplace.lease_task("investigation", "coordinator")
        if leased:
            self.coordinator._running_tasks[task_id] = {"task": task, "started_at": "now"}
        # Now cancel
        result = self.coordinator.cancel_task("cancel-test")
        assert result is True

    def test_cancel_nonexistent_task(self):
        """Test cancelling a non-existent task."""
        result = self.coordinator.cancel_task("nonexistent")
        assert result is False

    def test_execute_parallel_tasks(self):
        """Test executing tasks in parallel."""
        def runner(task):
            return {"status": "completed", "result": f"done-{task.task_id}"}

        tasks = [
            MarketplaceTask(task_id=f"p-{i}", title=f"Task {i}", capability="investigation")
            for i in range(3)
        ]
        results = self.coordinator.execute_parallel(tasks, runner)
        assert len(results) == 3
        for r in results.values():
            assert r["status"] == "completed"

    def test_cancel_all(self):
        """Test cancelling all running tasks."""
        task = MarketplaceTask(task_id="ca-1", title="Cancel all test", capability="investigation")
        task_id = self.coordinator.marketplace.submit_task(task)
        leased = self.coordinator.marketplace.lease_task("investigation", "coordinator")
        if leased:
            self.coordinator._running_tasks[task_id] = {"task": task, "started_at": "now"}
        count = self.coordinator.cancel_all()
        assert count >= 1

    def test_execute_sequential(self):
        """Test executing tasks sequentially."""
        def runner(task):
            return {"status": "completed", "result": f"done-{task.task_id}"}

        tasks = [
            MarketplaceTask(task_id=f"s-{i}", title=f"Seq {i}", capability="investigation")
            for i in range(2)
        ]
        results = self.coordinator.execute_sequential(tasks, runner)
        assert len(results) == 2
        for r in results.values():
            assert r["status"] == "completed"
