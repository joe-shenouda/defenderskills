"""Setuptools build hook that bundles the root skills catalog into wheels.

The root skills/ directory remains the single source of truth for the Agent
Skill catalog, Claude plugin manifest, and GitHub skill installers. Wheels and
sdists copy it into defenderskills/_skills so pipx/uvx installs work outside
the repository checkout.
"""
from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py


class BuildPyWithSkills(_build_py):
    def run(self) -> None:
        super().run()
        source = Path(__file__).resolve().parent / "skills"
        target = Path(self.build_lib) / "defenderskills" / "_skills"
        if source.is_dir():
            shutil.copytree(
                source,
                target,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )


setup(cmdclass={"build_py": BuildPyWithSkills})
