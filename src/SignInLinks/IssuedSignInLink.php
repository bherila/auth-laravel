<?php

namespace BWH\Auth\SignInLinks;

use BWH\Auth\Models\SignInLink;

/**
 * A link {@see SignInLinks::issue()} just created, with the only copy of its URL.
 *
 * The URL carries the link's secret. It is not stored anywhere, and it is kept out of
 * var_dump() and debug output, so print it once and let it go.
 */
final readonly class IssuedSignInLink
{
    public function __construct(
        public SignInLink $link,
        #[\SensitiveParameter] private string $url,
    ) {}

    /** The single-use sign-in URL. Show it to the operator once; never log it. */
    public function url(): string
    {
        return $this->url;
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['link' => $this->link->getKey(), 'url' => '[redacted]'];
    }
}
