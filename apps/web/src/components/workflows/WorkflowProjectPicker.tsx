import { useAtomValue } from "@effect/atom-react";
import { selectProjectGroupingSettings } from "@t3tools/client-runtime/state/project-grouping";
import { useNavigate } from "@tanstack/react-router";

import { openCommandPalette } from "~/commandPaletteBus";
import { useClientSettings } from "~/hooks/useSettings";
import {
  getSidebarProjectSettingsKey,
  projectGroupsSpanEnvironments,
  type SidebarProjectSnapshot,
} from "~/sidebarProjectGrouping";
import { useProjects } from "~/state/entities";
import { useEnvironmentMachines, usePrimaryEnvironmentId } from "~/state/environments";
import { primaryServerKeybindingsAtom } from "~/state/server";
import { SidebarProjectScopeMenu } from "../sidebar/SidebarProjectScopeMenu";

/** The sidebar's project picker, scoping the runs of one environment. */
export function WorkflowProjectPicker(props: {
  readonly groups: readonly SidebarProjectSnapshot[];
  readonly selected: readonly SidebarProjectSnapshot[];
  readonly onChange: (keys: readonly string[]) => void;
  readonly onClosed: () => void;
}) {
  const navigate = useNavigate();
  const projects = useProjects();
  const groupingSettings = useClientSettings(selectProjectGroupingSettings);
  const primaryEnvironmentId = usePrimaryEnvironmentId();
  const environmentMachineById = useEnvironmentMachines();
  const keybindings = useAtomValue(primaryServerKeybindingsAtom);
  const keys = props.selected.map((group) => group.projectKey);
  return (
    <SidebarProjectScopeMenu
      trigger="field"
      scopeGroups={props.groups}
      scopedProjectGroups={props.selected}
      projectScopeKeys={keys}
      showProjectEnvironments={projectGroupsSpanEnvironments(props.groups)}
      primaryEnvironmentId={primaryEnvironmentId}
      environmentMachineById={environmentMachineById}
      keybindings={keybindings}
      onSetProjectScopeKeys={props.onChange}
      onToggleProjectScopeKey={(key) =>
        props.onChange(
          keys.includes(key) ? keys.filter((candidate) => candidate !== key) : [...keys, key],
        )
      }
      onOpenProjectSettings={(group) =>
        void navigate({
          to: "/projects/$projectKey",
          params: { projectKey: getSidebarProjectSettingsKey(group, groupingSettings, projects) },
        })
      }
      onOpenAddProject={() => openCommandPalette({ open: "add-project" })}
      onClosed={props.onClosed}
    />
  );
}
