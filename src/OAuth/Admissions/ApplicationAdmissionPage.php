<?php

namespace BWH\Auth\OAuth\Admissions;

/** One validated page of this application's admissions, oldest first. */
final readonly class ApplicationAdmissionPage
{
    /**
     * @param  list<ApplicationAdmission>  $admissions
     * @param  int|null  $nextAfter  pass back as `after` for the next page; null on the last page
     */
    public function __construct(
        public array $admissions,
        public ?int $nextAfter,
    ) {}
}
