<?php

namespace BWH\Auth\Invitations;

use BWH\Auth\OAuth\Invitations\ApplicationInviteLinks;
use BWH\Auth\OAuth\Invitations\CreatedInviteLink;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Date;
use SensitiveParameter;

/**
 * An Eloquent record of a personal invite link ({@see ApplicationInviteLinks}), so the person who
 * made it can copy it again and the application can show its own page for it. For a model that
 * implements {@see StoredInviteLink}, with these columns besides the application's own:
 *
 *     $table->unsignedBigInteger('provider_link_id')->unique();
 *     $table->char('code_hash', 64)->unique();
 *     $table->text('code')->nullable();
 *     $table->text('provider_url')->nullable();
 *     $table->string('status', 16)->default('active');
 *     $table->dateTime('expires_at');
 *     $table->dateTime('status_checked_at')->nullable();
 *
 * The code and the provider's address are encrypted, never serialized, and cleared once the link
 * is over. The hash finds the record a visitor's code belongs to.
 *
 * @mixin Model
 */
trait HasInviteLink
{
    public function initializeHasInviteLink(): void
    {
        $this->mergeCasts([
            'provider_link_id' => 'integer', 'code' => 'encrypted', 'provider_url' => 'encrypted',
            'expires_at' => 'datetime', 'status_checked_at' => 'datetime',
        ]);
        $this->makeHidden(['code_hash', 'code', 'provider_url']);
    }

    /**
     * Save a link just made, with the application's own columns.
     *
     * @param  array<string, mixed>  $attributes
     */
    public static function keepInviteLink(CreatedInviteLink $made, array $attributes = []): static
    {
        $record = new static;
        $record->forceFill([
            ...$attributes,
            'provider_link_id' => $made->link->id,
            'code_hash' => self::inviteCodeHash($made->code),
            'code' => $made->code,
            'provider_url' => $made->url,
            'status' => $made->link->status,
            // Stored as wall-clock time and read back in the application's timezone.
            'expires_at' => Date::instance($made->link->expiresAt)->setTimezone(date_default_timezone_get()),
            'status_checked_at' => Date::now(),
        ])->save();

        return $record;
    }

    public function inviteLinkId(): int
    {
        return (int) $this->getAttribute('provider_link_id');
    }

    public function inviteLinkStatus(): string
    {
        $status = (string) $this->getAttribute('status');

        return $status === 'active' && $this->getAttribute('expires_at') <= Date::now() ? 'expired' : $status;
    }

    /** One recorded as over stays over: an older answer from the provider cannot reopen it. */
    public function recordInviteLinkStatus(string $status): bool
    {
        $over = $status !== 'active';
        $ended = $this->newQueryWithoutScopes()->whereKey($this->getKey())->where('status', 'active')->update([
            'status' => $status,
            'status_checked_at' => $this->fromDateTime(Date::now()),
            ...($over ? ['code' => null, 'provider_url' => null] : []),
        ]) > 0;
        $current = $this->newQueryWithoutScopes()->whereKey($this->getKey())->first();
        if ($current !== null) {
            $this->setRawAttributes($current->getAttributes(), sync: true);
        }

        return $ended && $over;
    }

    /**
     * Links not known to be over. Some may have expired since: see {@see inviteLinkStatus()}.
     *
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeActiveInviteLinks(Builder $query): Builder
    {
        return $query->where($query->qualifyColumn('status'), 'active');
    }

    /**
     * The link a visitor's code belongs to, while it can still be used.
     *
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeUsableInviteCode(Builder $query, #[SensitiveParameter] string $code): Builder
    {
        return $this->scopeInviteCode($query, $code)
            ->where($query->qualifyColumn('status'), 'active')
            ->where($query->qualifyColumn('expires_at'), '>', $this->fromDateTime(Date::now()));
    }

    /**
     * The link a visitor's code belongs to, over or not: whoever used it may open it again.
     *
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeInviteCode(Builder $query, #[SensitiveParameter] string $code): Builder
    {
        return $query->where($query->qualifyColumn('code_hash'), self::inviteCodeHash($code));
    }

    /** Case, dashes and spaces do not matter, as at the provider. */
    private static function inviteCodeHash(#[SensitiveParameter] string $code): string
    {
        return hash('sha256', 'invite-link:'.strtoupper((string) preg_replace('/[\s-]+/', '', $code)));
    }
}
