<?php

declare(strict_types=1);

namespace MybbMcp\Web;

use MybbMcp\Auth\OAuthService;

final class UserConnectionsController
{
    public function handle(): void
    {
        global $footer, $header, $headerinclude, $lang, $mybb, $templates, $theme, $usercpnav;

        if ((int) $mybb->user['uid'] <= 0) {
            error_no_permission();
        }
        $lang->load('mybb_mcp');
        $oauth = OAuthService::fromGlobals();
        if ($mybb->request_method === 'post') {
            verify_post_check($mybb->get_input('my_post_key'));
            $oauth->revokeGrant((string) $mybb->get_input('grant_id'), (int) $mybb->user['uid']);
            redirect('usercp.php?action=mybb_mcp', $lang->mybb_mcp_revoked);
        }

        $rows = [];
        foreach ($oauth->grantsForUser((int) $mybb->user['uid']) as $grant) {
            $name = htmlspecialchars_uni((string) ($grant['client_name'] ?: $grant['client_id']));
            $clientIdUrl = isset($grant['client_id_url']) ? trim((string) $grant['client_id_url']) : '';
            if ($clientIdUrl !== '') {
                $client_details = '<small><strong>'.htmlspecialchars_uni((string) $lang->mybb_mcp_client_type_cimd).'</strong> &middot; <span style="word-break:break-all">'.htmlspecialchars_uni($clientIdUrl).'</span>';
                $expiresAt = isset($grant['expires_at']) ? (int) $grant['expires_at'] : 0;
                $cacheLabel = $expiresAt > TIME_NOW
                    ? $lang->sprintf($lang->mybb_mcp_cimd_cached_until, my_date((string) $mybb->settings['dateformat'].' '.(string) $mybb->settings['timeformat'], $expiresAt))
                    : $lang->mybb_mcp_cimd_cache_expired;
                $client_details .= '<br />'.htmlspecialchars_uni((string) $cacheLabel).'</small>';
            } else {
                $client_details = '<small><strong>'.htmlspecialchars_uni((string) $lang->mybb_mcp_client_type_dcr).'</strong> &middot; '.htmlspecialchars_uni((string) $grant['client_id']).'</small>';
            }
            $scopeLabels = [];
            foreach (preg_split('/\s+/', trim((string) $grant['scopes']), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $scope) {
                $languageKey = 'mybb_mcp_scope_'.str_replace([':', '-'], '_', $scope);
                $scopeLabels[] = htmlspecialchars_uni(isset($lang->$languageKey) ? (string) $lang->$languageKey : $scope);
            }
            $scope_list = $scopeLabels === [] ? '&mdash;' : implode('<br />', $scopeLabels);
            $updated = htmlspecialchars_uni(my_date((string) $mybb->settings['dateformat'].' '.(string) $mybb->settings['timeformat'], (int) $grant['updated_at']));
            $grantId = htmlspecialchars_uni((string) $grant['grant_id']);
            $status = (int) $grant['revoked_at'] === 0 ? $lang->mybb_mcp_active : $lang->mybb_mcp_inactive;
            $button = '';
            if ((int) $grant['revoked_at'] === 0) {
                $button = '<form method="post" action="usercp.php?action=mybb_mcp"><input type="hidden" name="my_post_key" value="'.htmlspecialchars_uni((string) $mybb->post_code).'" /><input type="hidden" name="grant_id" value="'.$grantId.'" /><input type="submit" class="button" value="'.htmlspecialchars_uni((string) $lang->mybb_mcp_revoke).'" /></form>';
            }
            $connectionRow = '';
            eval('$connectionRow = "'.$templates->get('mybb_mcp_usercp_connection').'";');
            $rows[] = $connectionRow;
        }
        $connection_rows = $rows === []
            ? '<tr><td class="trow1" colspan="5" align="center">'.htmlspecialchars_uni((string) $lang->mybb_mcp_no_connections).'</td></tr>'
            : implode('', $rows);
        add_breadcrumb($lang->mybb_mcp_connections, 'usercp.php?action=mybb_mcp');
        $page = '';
        eval('$page = "'.$templates->get('mybb_mcp_usercp').'";');
        output_page($page);
    }
}
