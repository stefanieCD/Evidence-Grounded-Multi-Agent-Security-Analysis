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

"""Adapted CaMeL capability primitives; not the CaMeL interpreter or security guarantee."""

from .capabilities import Capabilities
from .utils import HasDependenciesAndMetadata, get_all_readers, get_all_sources

__all__ = ["Capabilities", "HasDependenciesAndMetadata", "get_all_readers", "get_all_sources"]
