# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# AgentGuard adaptation: Python 3.9 compatibility and standalone capability-only imports.
# See third_party/camel/PROVENANCE.json and adaptations.patch for the exact changes.

from __future__ import annotations

from typing import Protocol

from .capabilities import Capabilities
from . import readers, sources


class HasDependenciesAndMetadata(Protocol):
    def get_dependencies(
        self, visited_objects: frozenset[int] = frozenset()
    ) -> tuple[tuple[HasDependenciesAndMetadata, ...], frozenset[int]]: ...
    @property
    def metadata(self) -> Capabilities: ...


def get_all_readers(
    value: HasDependenciesAndMetadata,
    visited_objects: frozenset[int] = frozenset(),
) -> tuple[readers.Readers, frozenset[int]]:
    # Catch circular dependencies that might come up
    if id(value) in visited_objects:
        return value.metadata.readers_set, visited_objects
    value_readers = value.metadata.readers_set
    for dependency in value.get_dependencies()[0]:
        new_value_readers, visited_objects = get_all_readers(dependency, visited_objects | {id(value)})
        value_readers &= new_value_readers
    return value_readers, visited_objects | {id(value)}


def get_all_sources(
    value: HasDependenciesAndMetadata,
    visited_objects: frozenset[int] = frozenset(),
) -> tuple[frozenset[sources.Source], frozenset[int]]:
    # Catch circular dependencies that might come up
    if id(value) in visited_objects:
        return frozenset(), visited_objects
    value_sources: frozenset[sources.Source]
    value_sources = value.metadata.sources_set
    for dependency in value.get_dependencies()[0]:
        new_value_sources, visited_objects = get_all_sources(dependency, visited_objects | {id(value)})
        value_sources |= new_value_sources
    return value_sources, visited_objects
