<?php

namespace BWH\Auth\OAuth\Admissions;

/** One validated page of redemptions of this application's invite codes, oldest first. */
final readonly class ApplicationCodeRedemptionPage
{
    /**
     * @param  list<ApplicationCodeRedemption>  $redemptions
     * @param  int|null  $nextAfter  pass back as `after` for the next page; null on the last page
     */
    public function __construct(
        public array $redemptions,
        public ?int $nextAfter,
    ) {}
}
