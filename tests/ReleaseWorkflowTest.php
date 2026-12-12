<?php

namespace BWH\Auth\Tests;

use PHPUnit\Framework\TestCase;

final class ReleaseWorkflowTest extends TestCase
{
    public function test_both_publishers_require_the_same_maintainer_verified_main_tag(): void
    {
        $workflow = (string) file_get_contents(__DIR__.'/../.github/workflows/release.yml');
        $check = (string) file_get_contents(__DIR__.'/../.github/scripts/verify-release-tag.sh');

        self::assertStringContainsString('ref: main', $workflow);
        self::assertStringContainsString('run: bash .github/scripts/verify-release-tag.sh', $workflow);
        self::assertSame(2, substr_count($workflow, 'needs: verify-tag'));
        self::assertSame(2, substr_count($workflow, 'EXPECTED_TAG: ${{ needs.verify-tag.outputs.tag }}'));
        self::assertSame(2, substr_count($workflow, '= "$EXPECTED_TAG"'));
        self::assertStringContainsString('git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main', $check);
        self::assertStringContainsString('.verification.verified == true and .tag == $name', $check);
        self::assertStringContainsString('users/bherila/ssh_signing_keys', $check);
        self::assertStringContainsString('users/bherila/gpg_keys', $check);
        self::assertSame(2, substr_count($check, 'verify-tag "$tag"'));
    }
}
