<?php

namespace BWH\Auth\Models;

use BWH\Auth\SignInLinks\SignInLinks;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * A break-glass sign-in link issued by `bherila-auth:sign-in-link`.
 *
 * Only the SHA-256 hash of the link's secret is stored; the secret itself is printed once by
 * the command and never persisted or logged. A link is spent by one conditional update (see
 * {@see SignInLinks::consume()}), so of two concurrent submissions only
 * one signs in.
 *
 * @property int $id
 * @property string $user_id
 * @property string $token_hash
 * @property string $reason
 * @property string|null $created_by
 * @property Carbon $expires_at
 * @property Carbon|null $used_at
 * @property string|null $used_ip
 * @property Carbon|null $revoked_at
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
class SignInLink extends Model
{
    public const TABLE = 'auth_sign_in_links';

    protected $table = self::TABLE;

    /** @var list<string> */
    protected $fillable = [
        'user_id',
        'token_hash',
        'reason',
        'created_by',
        'expires_at',
        'used_at',
        'used_ip',
        'revoked_at',
    ];

    /** @var list<string> */
    protected $hidden = ['token_hash'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
            'used_at' => 'datetime',
            'revoked_at' => 'datetime',
        ];
    }

    /** Whether the link can still be spent: not used, not revoked and not expired. */
    public function isUsable(): bool
    {
        return $this->used_at === null && $this->revoked_at === null && $this->expires_at->isFuture();
    }

    /**
     * Why the link cannot be spent, for the audit log: `used`, `revoked`, `expired`, or null
     * when it still can be.
     */
    public function unusableReason(): ?string
    {
        return match (true) {
            $this->used_at !== null => 'used',
            $this->revoked_at !== null => 'revoked',
            ! $this->expires_at->isFuture() => 'expired',
            default => null,
        };
    }
}
