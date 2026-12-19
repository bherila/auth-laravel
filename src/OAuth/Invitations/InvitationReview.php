<?php

namespace BWH\Auth\OAuth\Invitations;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;

/**
 * Freeze admission-only proposals for a separately authenticated browser.
 * The caller supplies a current, server-derived binding and reauthorizes each delivery.
 */
final class InvitationReview
{
    public const LIMIT = 20;

    /** @param list<string> $recipients */
    public function propose(string $binding, string $action, array $recipients): string
    {
        abort_unless(in_array($action, ['send', 'resend', 'revoke'], true), 422);
        $rules = $action === 'send' ? ['email:rfc', 'max:254'] : ['regex:/^[a-zA-Z0-9_-]{1,80}$/D'];
        Validator::make(compact('recipients'), [
            'recipients' => ['required', 'array', 'list', 'min:1', 'max:'.self::LIMIT],
            'recipients.*' => ['required', 'string', 'distinct:ignore_case', ...$rules],
        ])->validate();
        $id = (string) Str::uuid();
        $expires = now()->addMinutes(10)->timestamp;
        abort_unless(Cache::put($this->key($binding, $id), compact('action', 'recipients', 'expires'), 600), 503);

        return $id;
    }

    private function key(string $binding, string $id): string
    {
        abort_unless($binding !== '' && Str::isUuid($id), 403);

        return 'invitation-review:'.hash('sha256', $binding).':'.$id;
    }

    /** @return array{action: string, recipients: list<string>, expires: int} */
    public function read(string $binding, string $id): array
    {
        $key = $this->key($binding, $id);
        $plan = Cache::get($key);
        abort_unless(is_array($plan) && $plan['expires'] > now()->timestamp && ! Cache::has($key.':used'), 409);

        return $plan;
    }

    /** @return array{action: string, recipients: list<string>, expires: int, confirmation: string} */
    public function preview(string $binding, string $id, string $session): array
    {
        abort_if($session === '', 403);
        $plan = $this->read($binding, $id);
        $confirmation = Str::random(64);
        $key = $this->key($binding, $id).':'.hash('sha256', $session);
        abort_unless(Cache::put($key, hash('sha256', $confirmation), 600), 503);

        return [...$plan, 'confirmation' => $confirmation];
    }

    /** Claim before any external side effect. Never retry an uncertain delivery automatically. */
    public function claim(string $binding, string $id, string $session, string $confirmation): array
    {
        abort_if($session === '', 403);
        $plan = $this->read($binding, $id);
        $key = $this->key($binding, $id);
        $digest = Cache::get($key.':'.hash('sha256', $session));
        abort_unless(is_string($digest) && hash_equals($digest, hash('sha256', $confirmation)), 409);
        abort_unless(Cache::add($key.':used', true, 660), 409);
        Cache::forget($key);

        return $plan;
    }
}
