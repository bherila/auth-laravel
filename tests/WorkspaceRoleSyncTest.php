<?php

namespace BWH\Auth\Tests;

use BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\Auth\OAuth\DelegatedAccess\WorkspaceRoleSync;
use PHPUnit\Framework\TestCase;

final class WorkspaceRoleSyncTest extends TestCase
{
    public function test_membership_lifecycle_preserves_other_workspaces_and_direct_roles(): void
    {
        $app = new class implements ApplicationAccessAdapter
        {
            public array $other = ['id' => 'two', 'role' => 'owner'];

            public array $rows = [];

            public array $writes = [];

            public function handle(string $actorSubject, array $payload): array
            {
                if ($payload['operation'] === 'update') {
                    $this->writes[] = $payload;
                    $this->rows = $payload['access']['workspaces'];
                }

                return ['revision' => 'v1', 'access' => ['workspaces' => $this->rows]];
            }
        };
        $sync = new WorkspaceRoleSync($app, 'sponsor', 'one', ['member']);
        $app->rows = [$app->other];
        $this->assertSame('grant', $sync->reconcile('person', true, null, null)['action']);
        $this->assertSame([], $app->writes);
        $claim = ['membership' => 'first', 'prior' => null];
        $sync->reconcile('person', true, null, null, true);
        $this->assertSame('v1', $app->writes[0]['expected_revision']);
        $this->assertSame('admin', $app->rows[1]['role']);
        $this->assertSame('keep', $sync->reconcile('person', true, 'first', $claim, true)['action']);
        $this->assertSame('detach', $sync->reconcile('person', false, 'replacement', $claim, true)['action']);
        $this->assertSame('keep', $sync->reconcile('person', false, 'first', null, true)['action']);
        $this->assertCount(1, $app->writes);
        $sync->reconcile('person', false, 'first', $claim, true);
        $this->assertSame([$app->other], $app->rows);
        $app->rows[] = ['id' => 'one', 'role' => 'member'];
        $claim['prior'] = $sync->reconcile('person', true, 'first', null, true)['prior'];
        $this->assertSame('member', $claim['prior']);
        $sync->reconcile('person', false, 'first', $claim, true);
        $this->assertSame('member', $app->rows[1]['role']);
        $app->rows[1]['role'] = 'owner';
        $this->assertSame('keep', $sync->reconcile('person', true, 'first', null, true)['action']);
        $this->assertSame('detach', $sync->reconcile('person', false, 'first', $claim, true)['action']);
        $this->assertCount(4, $app->writes);
        $ids = array_column($app->writes, 'operation_id');
        $this->assertCount(4, array_unique($ids));
        foreach ($ids as $id) {
            $this->assertTrue(DelegatedContract::validOperationId($id));
        }
        $this->expectException(\LogicException::class);
        $sync->reconcile('sponsor', true, null, null, true);
    }
}
