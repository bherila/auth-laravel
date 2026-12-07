<?php

namespace BWH\Auth\OAuth\Admissions;

use BWH\Auth\OAuth\Invitations\ApplicationInviteCodes;
use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use DateTimeImmutable;
use DateTimeZone;

/**
 * Reads this application's admissions from the identity provider: how and when each person first
 * gained access, and who invited them. An application builds features such as an invite tree
 * from them, keyed by OAuth subject.
 *
 * Authenticated with this application's static OAuth client credential over the reconciliation
 * transport, so it has the same protections as the identity-status and tombstone clients: a
 * trusted HTTPS base URL, no redirects, bounded time and body size, and failures that never
 * carry credentials or response bodies. A page is validated against contract version 1 and
 * accepted whole or not at all.
 */
final readonly class ApplicationAdmissionsClient
{
    /** The provider's maximum page size. */
    public const MAX_LIMIT = 500;

    public const MAX_SUBJECT_LENGTH = 255;

    private const PATH = '/api/reconciliation/admissions';

    private const REDEMPTIONS_PATH = '/api/reconciliation/code-redemptions';

    /** 500 admissions, each with up to 2 KB of invite-code payload, fit with room to spare. */
    private const PAGE_BYTES = 2_097_152;

    private const PAGE_SECONDS = 10;

    private const SOURCE = '/^[a-z][a-z_]{0,31}$/D';

    private const TIMESTAMP = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/D';

    public function __construct(private ReconciliationTransport $transport) {}

    /**
     * Admissions after the given id, oldest first.
     *
     * @param  int  $after  the previous page's `nextAfter`, or 0 to start from the oldest
     *
     * @throws ApplicationAdmissionsUnavailable
     */
    public function page(int $after = 0, int $limit = 200): ApplicationAdmissionPage
    {
        if ($limit < 1 || $limit > self::MAX_LIMIT) {
            throw new \InvalidArgumentException('The admission page limit must be from 1 through '.self::MAX_LIMIT.'.');
        }
        if ($after < 0) {
            throw new \InvalidArgumentException('The admission cursor cannot be negative.');
        }

        return $this->read(['after' => $after, 'limit' => $limit], $limit, $after);
    }

    /**
     * One person's admission, or null when the provider has none for them.
     *
     * @throws ApplicationAdmissionsUnavailable
     */
    public function forSubject(string $subject): ?ApplicationAdmission
    {
        if ($subject === '' || strlen($subject) > self::MAX_SUBJECT_LENGTH) {
            throw new \InvalidArgumentException('The subject is not one the provider issues.');
        }
        $page = $this->read(['subject' => $subject, 'limit' => 1], 1, 0);
        $admission = $page->admissions[0] ?? null;
        if ($admission !== null && $admission->subject !== $subject) {
            throw self::invalid();
        }

        return $admission;
    }

    /**
     * Who redeemed this application's invite codes, oldest first, each with the code's payload:
     * at the provider signed in, by accepting the invitation a code sent them, or through
     * {@see ApplicationInviteCodes::redeem()}. Each person appears
     * once per code. Pass `$subject` for one person's.
     *
     * @param  int  $after  the previous page's `nextAfter`, or 0 to start from the oldest
     *
     * @throws ApplicationAdmissionsUnavailable
     */
    public function redemptions(int $after = 0, int $limit = 200, ?string $subject = null): ApplicationCodeRedemptionPage
    {
        if ($limit < 1 || $limit > self::MAX_LIMIT) {
            throw new \InvalidArgumentException('The redemption page limit must be from 1 through '.self::MAX_LIMIT.'.');
        }
        if ($after < 0) {
            throw new \InvalidArgumentException('The redemption cursor cannot be negative.');
        }
        if ($subject !== null && ($subject === '' || strlen($subject) > self::MAX_SUBJECT_LENGTH)) {
            throw new \InvalidArgumentException('The subject is not one the provider issues.');
        }
        $query = ['after' => $after, 'limit' => $limit, ...($subject === null ? [] : ['subject' => $subject])];
        $data = $this->guard(fn (): array => $this->transport->send('GET', self::REDEMPTIONS_PATH, $query, null, self::PAGE_BYTES, self::PAGE_SECONDS));

        if (($data['contract_version'] ?? null) !== 1
            || ! is_string($data['application'] ?? null)
            || ! is_array($items = $data['redemptions'] ?? null) || ! array_is_list($items)
            || count($items) > $limit || ! array_key_exists('next_after', $data)) {
            throw self::invalid();
        }
        $redemptions = [];
        $last = $after;
        foreach ($items as $item) {
            if (! is_array($item)
                || ! is_int($id = $item['id'] ?? null) || $id <= $last
                || ! self::isSubject($person = $item['subject'] ?? null) || ($subject !== null && $person !== $subject)
                || ! is_int($codeId = $item['code_id'] ?? null) || $codeId < 1
                || ($redeemedAt = self::timestamp($item['redeemed_at'] ?? null)) === null
                || ! array_key_exists('payload', $item)
                || ($item['payload'] !== null && (! is_array($item['payload']) || ($item['payload'] !== [] && array_is_list($item['payload']))))) {
                throw self::invalid();
            }
            $last = $id;
            $redemptions[] = new ApplicationCodeRedemption($id, $person, $codeId, $redeemedAt, $item['payload']);
        }
        $next = $data['next_after'];
        if ($next !== null && (! is_int($next) || $redemptions === [] || $next !== $last)) {
            throw self::invalid();
        }

        return new ApplicationCodeRedemptionPage($redemptions, $next);
    }

    /**
     * Every redemption by one person, across pages.
     *
     * @return list<ApplicationCodeRedemption>
     *
     * @throws ApplicationAdmissionsUnavailable
     */
    public function redemptionsFor(string $subject): array
    {
        $all = [];
        $after = 0;
        do {
            $page = $this->redemptions($after, self::MAX_LIMIT, $subject);
            array_push($all, ...$page->redemptions);
            $after = $page->nextAfter ?? 0;
        } while ($page->nextAfter !== null);

        return $all;
    }

    /** @param array<string, int|string> $query */
    private function read(array $query, int $limit, int $after): ApplicationAdmissionPage
    {
        $data = $this->guard(fn (): array => $this->transport->send('GET', self::PATH, $query, null, self::PAGE_BYTES, self::PAGE_SECONDS));

        if (($data['contract_version'] ?? null) !== 1
            || ! is_string($data['application'] ?? null)
            || ! is_array($items = $data['admissions'] ?? null) || ! array_is_list($items)
            || count($items) > $limit || ! array_key_exists('next_after', $data)) {
            throw self::invalid();
        }

        $admissions = [];
        $last = $after;
        foreach ($items as $item) {
            $admission = self::admission($item);
            // Strictly increasing ids: a repeated or reordered page is not the feed.
            if ($admission->id <= $last) {
                throw self::invalid();
            }
            $last = $admission->id;
            $admissions[] = $admission;
        }
        $next = $data['next_after'];
        if ($next !== null && (! is_int($next) || $admissions === [] || $next !== $last)) {
            throw self::invalid();
        }

        return new ApplicationAdmissionPage($admissions, $next);
    }

    private static function admission(mixed $item): ApplicationAdmission
    {
        if (! is_array($item)
            || ! is_int($id = $item['id'] ?? null) || $id < 1
            || ! self::isSubject($subject = $item['subject'] ?? null)
            || ! is_string($source = $item['source'] ?? null) || preg_match(self::SOURCE, $source) !== 1
            || ! array_key_exists('invited_by', $item)
            || ($item['invited_by'] !== null && ! self::isSubject($item['invited_by']))
            || ($admittedAt = self::timestamp($item['admitted_at'] ?? null)) === null
            || ! array_key_exists('payload', $item)
            || ($item['payload'] !== null && (! is_array($item['payload']) || ($item['payload'] !== [] && array_is_list($item['payload'])) || $source !== 'code'))) {
            throw self::invalid();
        }

        return new ApplicationAdmission($id, $subject, $source, $item['invited_by'], $admittedAt, $item['payload']);
    }

    /** @phpstan-assert-if-true string $value */
    private static function isSubject(mixed $value): bool
    {
        return is_string($value) && $value !== '' && strlen($value) <= self::MAX_SUBJECT_LENGTH;
    }

    /** An ISO 8601 instant with an explicit offset, in UTC; null for anything else, including impossible dates. */
    private static function timestamp(mixed $value): ?DateTimeImmutable
    {
        if (! is_string($value) || preg_match(self::TIMESTAMP, $value) !== 1) {
            return null;
        }
        try {
            $parsed = new DateTimeImmutable($value);
        } catch (\Exception) {
            return null;
        }
        $errors = DateTimeImmutable::getLastErrors();
        if ($errors !== false && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) {
            return null;
        }

        return $parsed->setTimezone(new DateTimeZone('UTC'));
    }

    private static function invalid(): ApplicationAdmissionsUnavailable
    {
        return new ApplicationAdmissionsUnavailable(ApplicationAdmissionsUnavailable::INVALID, 'The admissions response is invalid.');
    }

    /**
     * Run a transport call, reporting its failure in this client's own terms.
     *
     * @template T
     *
     * @param  \Closure(): T  $call
     * @return T
     */
    private function guard(\Closure $call): mixed
    {
        try {
            return $call();
        } catch (ReconciliationFailure $failure) {
            throw match (true) {
                $failure->reason === ReconciliationFailure::NOT_CONFIGURED => new ApplicationAdmissionsUnavailable(
                    ApplicationAdmissionsUnavailable::NOT_CONFIGURED, 'The admissions feed is not configured.'),
                $failure->reason === ReconciliationFailure::UNTRUSTED_URL => new ApplicationAdmissionsUnavailable(
                    ApplicationAdmissionsUnavailable::UNTRUSTED_URL, 'The admissions feed requires a trusted HTTPS base URL.'),
                $failure->reason === ReconciliationFailure::INVALID => self::invalid(),
                $failure->status === 429 => new ApplicationAdmissionsUnavailable(
                    ApplicationAdmissionsUnavailable::THROTTLED, 'The admissions feed is throttled.', $failure->retryAfter),
                $failure->status === 404 => new ApplicationAdmissionsUnavailable(
                    ApplicationAdmissionsUnavailable::NO_ACCESS_LIST, 'The provider keeps no admissions for this application: its access list is not active.'),
                default => new ApplicationAdmissionsUnavailable(
                    ApplicationAdmissionsUnavailable::UNAVAILABLE, 'The admissions feed is unavailable.'),
            };
        }
    }
}
