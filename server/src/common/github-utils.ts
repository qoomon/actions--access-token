import {components} from '@octokit/openapi-types';
import {z} from 'zod';
import {mapObjectEntries, tuplesOf} from './common-utils.js';
import {Octokit} from '../github-app-client';


// --- Functions -------------------------------------------------------------------------------------------------------

/**
 * Get immutable repository id for a given repository string
 * @param octokit
 * @param repository repository string e.g. 'github/sandbox'
 * @return immutable repository id string e.g. 'owner@ownerId/repo@repoId'
 */
export async function getImmutableRepository(
    octokit: Octokit,
    {owner, repo}: {owner: string, repo: string}
) {
  return octokit.rest.repos.get({owner, repo})
      .then((res) =>
          buildImmutableRepository(
              owner, res.data.owner.id,
              repo, res.data.id,
          )
      );
}

export function buildImmutableRepository(
    owner: string, ownerId: number,
    repo: string, repoId: number,
    ) {
  return `${owner}@${ownerId}/${repo}@${repoId}`;
}

/**
 * Get immutable owner id for a given owner name
 * @param octokit octokit
 * @param owner owner name e.g. 'github'
 * @return immutable owner id string e.g. 'owner@ownerId'
 */
export async function getOwnerId(octokit: Octokit, owner: string) {
  return octokit.rest.users.getByUsername({username: owner})
      .then((res) => res.data.id);
}

/**
 * Parse repository string to owner and repo
 * @param repository - repository string e.g. 'spongebob/sandbox'
 * @param owner - optional default owner if repository string does not contain owner
 * @return object with owner and repo
 */
export function parseRepository(repository: string, owner?: string) {
  const separatorIndex = repository.indexOf('/');
  if (separatorIndex === -1) {
    if (owner) {
      return {
        owner,
        repo: repository,
      }
    }
    throw new Error(`Invalid repository string: ${repository}`);
  }
  return {
    owner: repository.substring(0, separatorIndex),
    repo: repository.substring(separatorIndex + 1),
  };
}

/**
 * Parse subject to claims
 * @param subject - subject string e.g. 'repo:spongebob/sandbox:ref:refs/heads/main'
 * @return object with claims
 */
export function parseOIDCSubject(subject: string): Record<string, string | undefined> {
  const claims = tuplesOf(subject.split(':'));
  return Object.fromEntries(claims);
}

/**
 * Aggregated permission sets to a most permissive permission set
 * @param permissionSets - permission sets
 * @return aggregated permissions
 */
export function aggregatePermissions(permissionSets: Record<string, string>[]) {
  return permissionSets.reduce((result: Record<string, string>, permissions) => {
    Object.entries(permissions).forEach(([scope, permission]) => {
      if (!result[scope] || verifyPermission({
        granted: permission,
        requested: result[scope],
      })) {
        result[scope] = permission;
      }
    });
    return result;
  }, {});
}

/**
 * Returns true when both permission maps have exactly the same scopes and values
 */
export function arePermissionsEqual(
    permissionsA: Record<string, string>,
    permissionsB: Record<string, string>): boolean {
  const entriesA = Object.entries(permissionsA);
  const entriesB = Object.entries(permissionsB);
  return entriesA.length === entriesB.length &&
      entriesA.every(([scope, permission]) => permissionsB[scope] === permission);
}

/**
 * Verify permission is granted (admin > write > read)
 * @param granted - granted permission
 * @param requested - requested permission
 * @return true if permission was granted
 */
export function verifyPermission({requested, granted}: {
  requested?: string,
  granted?: string,
}): boolean {
  const PERMISSION_RANKING: string[] = ['read', 'write', 'admin'];

  if (!granted) return false;
  const grantedRank = PERMISSION_RANKING.indexOf(granted);
  if (grantedRank < 0) return false;

  if (!requested) return false;
  const requestedRank = PERMISSION_RANKING.indexOf(requested);
  if (requestedRank < 0) return false;

  return requestedRank <= grantedRank;
}

/**
 * Verify permissions
 * @see verifyPermission
 * @param requested - requested permissions
 * @param granted - granted permissions
 * @return granted and denied permissions
 */
export function verifyPermissions({requested, granted}: {
  requested: GitHubAppPermissions,
  granted: GitHubAppPermissions,
}): {
  granted: GitHubAppPermissions,
  pending: GitHubAppPermissions,
} {
  const result = {
    granted: {} as GitHubAppPermissions,
    pending: {} as GitHubAppPermissions,
  };
  Object.entries(requested).forEach(([scope, requestedPermission]) => {

    if (verifyPermission({
      granted: granted[scope as keyof GitHubAppPermissions],
      requested: requestedPermission,
    })) {
      (result.granted as Record<string, string>)[scope] = requestedPermission;
    } else {
      (result.pending as Record<string, string>)[scope] = requestedPermission;
    }
  });

  return result;
}

export function validatePermissions(permissions: Record<string, string>, scopeType: 'owner')
    : { valid: GitHubAppPermissions, invalid: Record<string, string> }
export function validatePermissions(permissions: Record<string, string>, scopeType: 'repo')
    : { valid: GitHubAppRepositoryPermissions, invalid: Record<string, string> }
/**
 * Verify repository permissions
 * @param permissions - permissions
 * @param scopeType - scope type, either 'owner' or 'repo'
 * @return invalid repository permissions
 */
export function validatePermissions(permissions: Record<string, string>, scopeType: 'owner' | 'repo') {
  const valid: GitHubAppPermissions = {};
  const invalid: Record<string, string> = {};

  const permissionsSchema = scopeType === 'owner'
      ? GitHubAppPermissionsSchema
      : GitHubAppRepositoryPermissionsSchema;

  Object.entries(permissions).forEach(([scope, permission]) => {
    if (permissionsSchema.keyof().safeParse(scope).success) {
      (valid as Record<string, string>)[scope] = permission;
    } else {
      invalid[scope] = permission;
    }
  });

  return {valid, invalid};
}

/**
 * Normalize permission scopes to dash case
 * @param permissions - permission object
 * @return normalised permission object
 */
export function normalizePermissionScopes(permissions: components['schemas']['app-permissions']): GitHubAppPermissions {
  return mapObjectEntries(permissions, ([scope, permission]) => [
    scope.replaceAll('_', '-'), permission,
  ]) as GitHubAppPermissions;
}

/**
 * Get workflow run url from OIDC token payload
 * @param token - OIDC token payload
 * @return workflow run url
 */
export function buildWorkflowRunUrl(token: GitHubActionsJwtPayload) {
  // workflowRunUrl example: https://github.com/qoomon/actions--access-token/actions/runs/9192965843/attempts/2
  return `https://github.com/${token.repository}/actions/runs/${token.run_id}` +
      `${token.attempts ? `/attempts/${token.attempts}` : ''}`;
}

// --- Schemas ---------------------------------------------------------------------------------------------------------

const GitHubRepositoryOwnerRegex = /^[a-z\d](-?[a-z\d])+$/i;
export const GitHubRepositoryOwnerSchema = z.string().regex(GitHubRepositoryOwnerRegex,
    {abort: true});
const GitHubRepositoryNameRegex = /^[a-z\d-._]+$/i;
export const GitHubRepositoryNameSchema = z.string().regex(GitHubRepositoryNameRegex,
    {abort: true});

export const GitHubRepositorySchema = z.string().regex(
    new RegExp(`^${GitHubRepositoryOwnerRegex.source.replace(/^\^|\$$/g, '')}` +
        `/${GitHubRepositoryNameRegex.source.replace(/^\^|\$$/g, '')}$`, 'i'),
    {abort: true});

export const GitHubAppRepositoryPermissionsSchema = z.strictObject({
  // ---- Repository Permissions ----
  'actions': z.enum(['read', 'write']),
  'actions-variables': z.enum(['read', 'write']),
  'administration': z.enum(['read', 'write']),
  'checks': z.enum(['read', 'write']),
  'codespaces': z.enum(['read', 'write']),
  'codespaces-lifecycle-admin': z.enum(['read', 'write']),
  'codespaces-metadata': z.enum(['read', 'write']),
  'codespaces-secrets': z.enum(['write']),
  'contents': z.enum(['read', 'write']),
  'custom-properties': z.enum(['read', 'write']),
  'dependabot-secrets': z.enum(['read', 'write']),
  'deployments': z.enum(['read', 'write']),
  'discussions': z.enum(['read', 'write']),
  'environments': z.enum(['read', 'write']),
  'issues': z.enum(['read', 'write']),
  'merge-queues': z.enum(['read', 'write']),
  'metadata': z.enum(['read', 'write']),
  'packages': z.enum(['read', 'write']),
  'pages': z.enum(['read', 'write']),
  'projects': z.enum(['read', 'write', 'admin']),
  'pull-requests': z.enum(['read', 'write']),
  'repository-advisories': z.enum(['read', 'write']),
  'repository-hooks': z.enum(['read', 'write']),
  'repository-projects': z.enum(['read', 'write', 'admin']),
  'secret-scanning-alerts': z.enum(['read', 'write']),
  'secrets': z.enum(['read', 'write']),
  'security-events': z.enum(['read', 'write']),
  'single-file': z.enum(['read', 'write']),
  'statuses': z.enum(['read', 'write']),
  'team-discussions': z.enum(['read', 'write']),
  'vulnerability-alerts': z.enum(['read', 'write']),
  'workflows': z.enum(['write']),
}).partial();
export type GitHubAppRepositoryPermissions = z.infer<typeof GitHubAppRepositoryPermissionsSchema>;

export const GitHubAppOrganizationPermissionsSchema = z.strictObject({
  // ---- Organization Permissions ----
  'members': z.enum(['read', 'write']),
  'organization-actions-variables': z.enum(['read', 'write']),
  'organization-administration': z.enum(['read', 'write']),
  'organization-announcement-banners': z.enum(['read', 'write']),
  'organization-codespaces': z.enum(['read', 'write']),
  'organization-codespaces-secrets': z.enum(['read', 'write']),
  'organization-codespaces-settings': z.enum(['read', 'write']),
  'organization-copilot-seat-management': z.enum(['read', 'write']),
  'organization-custom-org-roles': z.enum(['read', 'write']),
  'organization-custom-properties': z.enum(['read', 'write', 'admin']),
  'organization-custom-roles': z.enum(['read', 'write']),
  'organization-dependabot-secrets': z.enum(['read', 'write']),
  'organization-events': z.enum(['read']),
  'organization-hooks': z.enum(['read', 'write']),
  'organization-personal-access-token-requests': z.enum(['read', 'write']),
  'organization-personal-access-tokens': z.enum(['read', 'write']),
  'organization-plan': z.enum(['read']),
  'organization-projects': z.enum(['read', 'write', 'admin']),
  'organization-secrets': z.enum(['read', 'write']),
  'organization-self-hosted-runners': z.enum(['read', 'write']),
  'organization-user-blocking': z.enum(['read', 'write']),
}).partial();
export type GitHubAppOrganizationPermissions = z.infer<typeof GitHubAppOrganizationPermissionsSchema>;

export const GitHubAppPermissionsSchema = z.strictObject({
  ...GitHubAppRepositoryPermissionsSchema.shape,
  ...GitHubAppOrganizationPermissionsSchema.shape,
}).partial();
export type GitHubAppPermissions = z.infer<typeof GitHubAppPermissionsSchema>;

// --- Types -----------------------------------------------------------------------------------------------------------

export type GitHubActionsJwtPayload = {
  aud: string, // e.g. "actions.github.com",
  iss: string, // e.g. "https://token.actions.githubusercontent.com",
  sub: string, // e.g. "repo:qoomon/sandbox:ref:refs/heads/aws-github-access-manager",

  exp: string, // e.g. "1629780000",
  iat: string,
  jti: string, // e.g. "MjAyMS0wOC0xMlQxNTo0NDo0MC4wNzQyNzI0NjNa",
  nbf: string, // e.g. "1629776400",

  event_name: string, // e.g. "push",

  actor: string, // e.g. "qoomon",
  actor_id: string, // e.g. "3963394",

  base_ref: string, // e.g. "",
  head_ref: string, // e.g. "",
  sha: string, // e.g. "a61bd32ec51ea98212227f4bff728667f0ae340e",
  ref: string, // e.g. "refs/heads/aws-github-access-manager",
  ref_type: string, // e.g. "branch",
  ref_protected: string, // e.g. "false",

  repository_visibility: string, // e.g. "private",
  repository: string, // e.g. "qoomon/sandbox",
  repository_id: string, // e.g. "35282741",
  repository_owner: string, // e.g. "qoomon",
  repository_owner_id: string, // e.g. "3963394",

  environment: string, // e.g. "production",

  workflow: string, // e.g. "GitHub Actions Access Manager Example",
  workflow_ref: string, // e.g. "qoomon/sandbox/.github/workflows/github_actions_access_manager.example.yml@refs/heads/aws-github-access-manager",
  workflow_sha: string, // e.g. "a61bd32ec51ea98212227f4bff728667f0ae340e",

  job_workflow_ref: string, // e.g. "qoomon/sandbox/.github/workflows/github_actions_access_manager.example.yml@refs/heads/aws-github-access-manager",
  job_workflow_sha: string, // e.g. "a61bd32ec51ea98212227f4bff728667f0ae340e",

  run_id: string, // e.g. "6370333187",
  run_number: string, // e.g. "107",
  run_attempt: string, // e.g. "4",
  runner_environment: string, // e.g. "github-hosted",
  [key: string]: string,
};
