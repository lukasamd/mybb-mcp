<?php

declare(strict_types=1);

namespace MybbMcp\Runtime;

use MybbMcp\Config\Settings;

final class IdentityLoader
{
    public function load(int $userId): void
    {
        global $cache, $db, $groupscache, $lang, $mybb, $session;

        $groupscache = $cache->read('usergroups');
        if (!is_array($groupscache)) {
            $cache->update_usergroups();
            $groupscache = $cache->read('usergroups');
        }

        require_once MYBB_ROOT.'inc/class_session.php';
        $session = new \session();
        $session->ipaddress = get_ip();
        $session->packedip = my_inet_pton($session->ipaddress);
        $session->uid = $userId;
        $mybb->session = $session;

        if (is_banned_ip($session->ipaddress, false)) {
            throw new AccessDenied('Requests from this IP address are not allowed.');
        }

        if ($userId === 0) {
            $mybb->user = [
                'uid' => 0,
                'username' => '',
                'usergroup' => 1,
                'additionalgroups' => '',
                'displaygroup' => 1,
                'lastvisit' => TIME_NOW,
                'lastactive' => TIME_NOW,
                'suspendposting' => 0,
                'signature' => '',
                'pmfolders' => '',
                'pms_total' => 0,
                'pms_unread' => 0,
            ];
            $mybb->usergroup = $groupscache[1];
        } else {
            $query = $db->query('SELECT u.*, f.* FROM '.TABLE_PREFIX.'users u LEFT JOIN '.TABLE_PREFIX.'userfields f ON (f.ufid=u.uid) WHERE u.uid='.(int) $userId.' LIMIT 1');
            $user = $db->fetch_array($query);
            if (!is_array($user) || (int) $user['uid'] !== $userId) {
                throw new AccessDenied('The token owner no longer exists.');
            }

            $gid = (string) $user['usergroup'];
            if ((string) $user['additionalgroups'] !== '') {
                $gid .= ','.(string) $user['additionalgroups'];
            }
            $permissions = usergroup_permissions($gid);
            $displayGroup = (int) $user['displaygroup'] ?: (int) $user['usergroup'];
            $displayPermissions = usergroup_displaygroup($displayGroup);
            $mybb->user = $user;
            $mybb->usergroup = is_array($displayPermissions) ? array_merge($permissions, $displayPermissions) : $permissions;
            $mybb->user['pms_total'] = (int) $mybb->user['totalpms'];
            $mybb->user['pms_unread'] = (int) $mybb->user['unreadpms'];
        }

        if ((int) ($mybb->usergroup['isbannedgroup'] ?? 0) === 1) {
            throw new AccessDenied('Banned accounts cannot use MCP.');
        }
        if ((int) ($mybb->usergroup['canview'] ?? 0) !== 1) {
            throw new AccessDenied('This account cannot view the board.');
        }
        if ((int) $mybb->settings['boardclosed'] === 1 && (int) ($mybb->usergroup['canviewboardclosed'] ?? 0) !== 1) {
            throw new AccessDenied('The board is closed.');
        }
        if ($userId > 0 && !$this->belongsToAllowedGroup($mybb->user)) {
            throw new AccessDenied('This account is not in a group allowed to use MCP.');
        }

        $mybb->user['ismoderator'] = is_moderator(0, '', $userId);
        $language = (string) ($mybb->user['language'] ?: $mybb->settings['bblanguage']);
        if (!$lang->language_exists($language)) {
            $language = 'english';
        }
        $lang->set_language($language);
        $lang->load('global');
        $lang->load('messages');
    }

    /** @param array<string, mixed> $user */
    private function belongsToAllowedGroup(array $user): bool
    {
        return Settings::userInAllowedGroup((int) $user['usergroup'], (string) $user['additionalgroups']);
    }
}
