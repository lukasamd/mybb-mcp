<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

interface DnsResolver
{
    /** @return list<string> */
    public function resolve(string $host): array;
}
