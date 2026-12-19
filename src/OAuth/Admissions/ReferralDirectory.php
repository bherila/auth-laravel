<?php

namespace BWH\Auth\OAuth\Admissions;

/** Join only the application's visible accounts to this client's admission feed. */
final class ReferralDirectory
{
    /**
     * @param  iterable<ApplicationAdmission>  $admissions
     * @param  list<array{id: int|string, subject: ?string, label: string, parent?: int|string|null}>  $members
     * @return list<array{id: int|string, label: string, parent: int|string|null}>
     */
    public function members(iterable $admissions, array $members): array
    {
        $ids = $subjects = $parents = [];
        foreach ($members as $person) {
            $id = $person['id'];
            $subject = $person['subject'];
            if (isset($ids[$id]) || ($subject !== null && isset($subjects['sub:'.$subject]))) {
                throw new \InvalidArgumentException('Ambiguous directory member.');
            }
            $ids[$id] = $id;
            if ($subject !== null && $subject !== '') {
                $subjects['sub:'.$subject] = $id;
            }
        }
        foreach ($members as $person) {
            $parent = $person['parent'] ?? null;
            if ($parent !== null) {
                $parents[$person['id']] = $ids[$parent] ?? null;
            }
        }
        foreach ($admissions as $admission) {
            $child = $subjects['sub:'.$admission->subject] ?? null;
            if ($child !== null && ! array_key_exists($child, $parents)) {
                $parents[$child] = $subjects['sub:'.$admission->invitedBy] ?? null;
            }
        }
        $done = [];
        foreach ($ids as $id) {
            $path = [];
            while ($id !== null && ! isset($done[$id])) {
                if (isset($path[$id])) {
                    throw new \UnexpectedValueException('Cyclic invitation history.');
                }
                $path[$id] = true;
                $id = $parents[$id] ?? null;
            }
            $done += $path;
        }

        return array_map(static fn ($person) => [
            'id' => $person['id'], 'label' => $person['label'], 'parent' => $parents[$person['id']] ?? null,
        ], $members);
    }
}
