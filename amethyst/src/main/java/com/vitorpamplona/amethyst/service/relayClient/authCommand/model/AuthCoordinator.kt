/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.amethyst.service.relayClient.authCommand.model

import androidx.compose.runtime.Stable
import com.vitorpamplona.amethyst.isDebug
import com.vitorpamplona.amethyst.model.Account
import com.vitorpamplona.quartz.nip01Core.relay.client.INostrClient
import com.vitorpamplona.quartz.nip01Core.relay.client.auth.RelayAuthenticator
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerSync
import com.vitorpamplona.quartz.utils.Log
import kotlinx.coroutines.CoroutineScope
import java.util.concurrent.atomic.AtomicReference

class ScreenAuthAccount(
    val account: Account,
)

@Stable
class AuthCoordinator(
    client: INostrClient,
    scope: CoroutineScope,
) {
    // The foreground (logged-in) account. Updated atomically by
    // AccountSessionManager during login / switch / logoff, before the
    // new-account state propagates to UI or relay subscriptions. Keeping
    // this off the Compose lifecycle prevents the race where AUTH
    // challenges land in the gap between an account swap and the new
    // composition committing.
    private val foregroundAccount = AtomicReference<Account?>(null)
    private val authWithAccounts = ListWithUniqueSetCache<ScreenAuthAccount, Account> { it.account }
    private val tempAccount by lazy {
        NostrSignerSync()
    }

    val receiver =
        RelayAuthenticator(
            client,
            scope,
            signWithAllLoggedInUsers = { authTemplate ->
                val accounts = linkedSetOf<Account>()
                foregroundAccount.get()?.let { accounts.add(it) }
                accounts.addAll(authWithAccounts.distinct())

                val results =
                    accounts.mapNotNull {
                        if (it.signer.isWriteable()) {
                            try {
                                it.signer.sign(authTemplate)
                            } catch (e: Exception) {
                                Log.e("AuthCoordinator", "Failed trying to authenticate a writeable account", e)
                                null
                            }
                        } else {
                            null
                        }
                    }

                // Always auth, even with random keys
                if (!results.isEmpty()) {
                    results
                } else {
                    listOf(tempAccount.sign(authTemplate))
                }
            },
        )

    fun destroy() {
        receiver.destroy()
    }

    // Called by AccountSessionManager on login/switch/logoff. Must run
    // before the new account propagates to UI or relay subscriptions.
    fun setForegroundAccount(account: Account?) {
        if (isDebug) {
            Log.d("AuthCoordinator") { "Foreground account set to ${account?.signer?.pubKey}" }
        }
        foregroundAccount.set(account)
    }

    // This is called by main. Keep it really fast.
    fun subscribe(account: ScreenAuthAccount?) {
        if (account == null) return

        if (isDebug) {
            Log.d("AuthCoordinator") { "Watch $account" }
        }

        authWithAccounts.add(account)
    }

    // This is called by main. Keep it really fast.
    fun unsubscribe(account: ScreenAuthAccount?) {
        if (account == null) return

        if (isDebug) {
            Log.d("AuthCoordinator") { "Unwatch $account" }
        }

        authWithAccounts.remove(account)
    }
}
