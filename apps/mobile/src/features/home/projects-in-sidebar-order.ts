import { useAtomValue } from "@effect/atom-react";
import {
  homeProjectFilterScopes,
  homeProjectGroupOrder,
  sameHomeProjectFilterScopes,
} from "@t3tools/client-runtime/state/home-project-scopes";
import {
  sameProjectGroupOrder,
  sortProjectsByGroupOrder,
} from "@t3tools/client-runtime/state/project-grouping";
import type { SidebarProjectGroupingMode } from "@t3tools/contracts/settings";
import * as Atom from "effect/reactivity/Atom";
import { useMessages } from "gt-react-native";

import type { MessageResolver } from "../../i18n/messages";
import { useMobileProjectGroupingSettings } from "../../state/project-grouping";
import { environmentProjects } from "../../state/projects";
import { environmentThreadShells, steadyNavigationThreadShellsAtom } from "../../state/threads";

// Thread shells change on every agent tick, but the sidebar order they decide rarely does. The
// equality check keeps screens that list projects from re-rendering on each tick.
const sidebarProjectOrderFamily = Atom.family((mode: SidebarProjectGroupingMode) =>
  Atom.make((get) =>
    homeProjectGroupOrder({
      projects: get(environmentProjects.projectsAtom),
      threads: get(environmentThreadShells.threadShellsAtom),
      projectGroupingMode: mode,
    }),
  ).pipe(Atom.withEquality(sameProjectGroupOrder)),
);

export function useProjectsInSidebarOrder<Project extends { id: string; environmentId: string }>(
  projects: readonly Project[],
) {
  const { sidebarProjectGroupingMode } = useMobileProjectGroupingSettings();
  const scopes = useAtomValue(sidebarProjectOrderFamily(sidebarProjectGroupingMode));
  return sortProjectsByGroupOrder(projects, scopes);
}

const projectFilterScopesFamily = Atom.family((m: MessageResolver) =>
  Atom.family((mode: SidebarProjectGroupingMode) =>
    Atom.make((get) =>
      homeProjectFilterScopes(
        {
          projects: get(environmentProjects.projectsAtom),
          threads: get(steadyNavigationThreadShellsAtom),
          projectGroupingMode: mode,
        },
        m,
      ),
    ).pipe(Atom.withEquality(sameHomeProjectFilterScopes)),
  ),
);

/** The projects Home's filter lists, in its order. */
export function useProjectFilterScopes() {
  const { sidebarProjectGroupingMode } = useMobileProjectGroupingSettings();
  return useAtomValue(projectFilterScopesFamily(useMessages())(sidebarProjectGroupingMode));
}
