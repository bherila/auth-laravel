<?php

namespace BWH\Auth\OAuth\DelegatedAccess;

use LogicException;

/**
 * Reconcile one pinned workspace in the owner's projection. The caller locks
 * the membership and its provenance in the same transaction as the update.
 */
final readonly class WorkspaceRoleSync
{
    /**
     * @param  list<string>  $lowerRoles  Roles that can be temporarily elevated.
     */
    public function __construct(
        private ApplicationAccessAdapter $adapter,
        private string $actor,
        private string $workspace,
        private array $lowerRoles,
    ) {
        if ($actor === '' || $workspace === '' || array_intersect(['owner', 'admin'], $lowerRoles)) {
            throw new LogicException('Invalid role mapping.');
        }
    }

    /**
     * A null prior role means the group created the membership. A direct
     * grant of the same role survives when the group stops covering it.
     *
     * @param  array{membership:string,prior:?string}|null  $managed
     * @return array{action:string,prior:?string}
     */
    public function reconcile(string $subject, bool $wanted, ?string $membership, ?array $managed, bool $apply = false): array
    {
        if ($subject === '' || $subject === $this->actor) {
            throw new LogicException('The sponsor cannot be a sync target.');
        }
        $state = $this->adapter->handle($this->actor, ['operation' => 'read', 'subject' => $subject]);
        $rows = $state['access']['workspaces'] ?? [];
        $current = null;
        $others = [];
        foreach ($rows as $row) {
            if ($row['id'] === $this->workspace) {
                $current = $row['role'];
            } else {
                $others[] = ['id' => $row['id'], 'role' => $row['role']];
            }
        }
        if (($current === null) !== ($membership === null) || ($state['access']['application_admin'] ?? false)) {
            throw new LogicException('Membership projection changed.');
        }

        $prior = $managed['prior'] ?? null;
        if ($managed !== null && ($managed['membership'] !== $membership || $current !== 'admin')) {
            // Never remove or overwrite a replacement grant.
            return ['action' => 'detach', 'prior' => null];
        }
        if ($managed !== null && $prior !== null && ! in_array($prior, $this->lowerRoles, true)) {
            throw new LogicException('Unknown prior role.');
        }
        if ($managed !== null && ! $wanted) {
            $next = $prior;
            $action = $prior === null ? 'remove' : 'restore';
        } elseif ($wanted && ($current === null || in_array($current, $this->lowerRoles, true))) {
            $prior = $current;
            $next = 'admin';
            $action = 'grant';
        } else {
            return ['action' => 'keep', 'prior' => $prior];
        }

        if ($apply) {
            if ($next !== null) {
                $others[] = ['id' => $this->workspace, 'role' => $next];
            }
            $this->adapter->handle($this->actor, [
                'operation' => 'update',
                'operation_id' => DelegatedContract::operationId(),
                'subject' => $subject,
                'expected_revision' => $state['revision'],
                'access' => ['application_admin' => false, 'workspaces' => $others],
            ]);
        }

        return ['action' => $action, 'prior' => $prior];
    }
}
