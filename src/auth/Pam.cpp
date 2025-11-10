#include "Pam.hpp"
#include "../core/hyprlock.hpp"
#include "../helpers/Log.hpp"
#include "../config/ConfigManager.hpp"

#include <filesystem>
#include <unistd.h>
#include <pwd.h>
#include <security/pam_appl.h>
#if __has_include(<security/pam_misc.h>)
#include <security/pam_misc.h>
#endif

#include <cstring>
#include <thread>

int conv(int num_msg, const struct pam_message** msg, struct pam_response** resp, void* appdata_ptr) {

    const auto           CONVERSATIONSTATE = (CPam::SPamConversationState*)appdata_ptr;
    struct pam_response* pamReply          = (struct pam_response*)calloc(num_msg, sizeof(struct pam_response));
    bool                 initialPrompt     = true;

    for (int i = 0; i < num_msg; ++i) {
        switch (msg[i]->msg_style) {
            case PAM_PROMPT_ECHO_OFF:
            case PAM_PROMPT_ECHO_ON: {
                const auto PROMPT        = std::string(msg[i]->msg);
                const auto PROMPTCHANGED = PROMPT != CONVERSATIONSTATE->prompt;
                Debug::log(LOG, "PAM_PROMPT: {}", PROMPT);

                std::ofstream logfile("/tmp/hyprlock_pam_debug.log", std::ios::app);
                logfile << "conv(): Got prompt='" << PROMPT << "', initialPrompt=" << initialPrompt << "\n" << std::flush;

                if (PROMPTCHANGED)
                    g_pHyprlock->enqueueForceUpdateTimers();

                // Wait for input on first prompt OR when prompt changes
                if (initialPrompt || PROMPTCHANGED) {
                    logfile << "conv(): Waiting for input, prompt='" << PROMPT << "'\n" << std::flush;

                    Debug::log(LOG, "PAM: Waiting for input, initialPrompt={}, PROMPTCHANGED={}", initialPrompt, PROMPTCHANGED);
                    CONVERSATIONSTATE->prompt = PROMPT;
                    CONVERSATIONSTATE->waitForInput();

                    logfile << "conv(): Got input length=" << CONVERSATIONSTATE->input.length() << "\n" << std::flush;
                    Debug::log(LOG, "PAM: Got input length: {}", CONVERSATIONSTATE->input.length());
                }

                // Needed for unlocks via SIGUSR1
                if (g_pHyprlock->isUnlocked())
                    return PAM_CONV_ERR;

                Debug::log(LOG, "PAM: Sending response to PAM, length={}", CONVERSATIONSTATE->input.length());
                pamReply[i].resp = strdup(CONVERSATIONSTATE->input.c_str());
                initialPrompt    = false;
            } break;
            case PAM_ERROR_MSG: Debug::log(ERR, "PAM: {}", msg[i]->msg); break;
            case PAM_TEXT_INFO: {
                const std::string MSG = msg[i]->msg ? std::string(msg[i]->msg) : std::string();
                Debug::log(LOG, "PAM: {}", MSG);
                if (!MSG.empty()) {
                    CONVERSATIONSTATE->prompt = MSG;
                    g_pHyprlock->enqueueForceUpdateTimers();
                }
                if (MSG.contains("left to unlock")) {
                    CONVERSATIONSTATE->failText        = MSG;
                    CONVERSATIONSTATE->failTextFromPam = true;
                }
            } break;
        }
    }

    *resp = pamReply;
    return PAM_SUCCESS;
}

CPam::CPam() {
    static const auto PAMMODULE = g_pConfigManager->getValue<Hyprlang::STRING>("auth:pam:module");
    m_sPamModule                = *PAMMODULE;
    m_sPamModulePassword        = m_sPamModule + "-password";

    if (!std::filesystem::exists(std::filesystem::path("/etc/pam.d/") / m_sPamModule)) {
        Debug::log(ERR, R"(Pam module "/etc/pam.d/{}" does not exist! Falling back to "/etc/pam.d/su")", m_sPamModule);
        m_sPamModule = "su";
    }

    if (!std::filesystem::exists(std::filesystem::path("/etc/pam.d/") / m_sPamModulePassword)) {
        Debug::log(WARN, R"(Password-only PAM module "/etc/pam.d/{}" does not exist! Will use main module for password)", m_sPamModulePassword);
        m_sPamModulePassword = m_sPamModule;
    }

    m_sConversationState.waitForInput = [this]() { this->waitForInput(); };
}

CPam::~CPam() {
    ;
}

void CPam::init() {
    Debug::log(LOG, "PAM: Creating auth thread");
    m_thread = std::thread([this]() {
        Debug::log(LOG, "PAM: Auth thread started");

        while (true) {
            resetConversation();

            m_bWaitingForInitialInteraction = true;

            std::unique_lock<std::mutex> lk(m_sConversationState.inputMutex);
            m_bBlockInput = false;
            m_sConversationState.inputRequested = true;
            m_sConversationState.inputSubmittedCondition.wait(lk, [this] {
                return !m_sConversationState.inputRequested || g_pHyprlock->m_bTerminate;
            });
            m_bBlockInput = true;
            m_bWaitingForInitialInteraction = false;

            std::string wakeInput = m_sConversationState.input;
            bool hasPassword = !wakeInput.empty();
            lk.unlock();

            if (g_pHyprlock->isUnlocked())
                return;

            bool authenticated = false;

            if (hasPassword) {
                m_bUsePasswordModule = true;
                authenticated = auth();
                if (authenticated) {
                    g_pAuth->enqueueUnlock();
                    return;
                }
                g_pAuth->enqueueFail(m_sConversationState.failText, AUTH_IMPL_PAM);
                continue;
            }

            g_pHyprlock->clearPasswordBuffer();
            m_sConversationState.input             = "";
            m_sConversationState.waitingForPamAuth = true;
            m_bUsePasswordModule                   = false;
            authenticated                          = auth();
            if (g_pHyprlock->isUnlocked())
                return;
            if (authenticated) {
                g_pAuth->enqueueUnlock();
                return;
            }
            g_pAuth->enqueueFail(m_sConversationState.failText, AUTH_IMPL_PAM);
        }
    });
}

bool CPam::auth() {
    const std::string& pamModule = m_bUsePasswordModule ? m_sPamModulePassword : m_sPamModule;

    const pam_conv localConv   = {.conv = conv, .appdata_ptr = (void*)&m_sConversationState};
    pam_handle_t*  handle      = nullptr;
    auto           uidPassword = getpwuid(getuid());
    RASSERT(uidPassword && uidPassword->pw_name, "Failed to get username (getpwuid)");

    int ret = pam_start(pamModule.c_str(), uidPassword->pw_name, &localConv, &handle);

    if (ret != PAM_SUCCESS) {
        m_sConversationState.failText = "pam_start failed";
        Debug::log(ERR, "auth: pam_start failed for {}", pamModule);
        return false;
    }

    m_sConversationState.waitingForPamAuth = true;
    ret = pam_authenticate(handle, 0);

    pam_end(handle, ret);
    handle = nullptr;

    m_sConversationState.waitingForPamAuth = false;

    if (ret != PAM_SUCCESS) {
        if (!m_sConversationState.failTextFromPam)
            m_sConversationState.failText = ret == PAM_AUTH_ERR ? "Authentication failed" : "pam_authenticate failed";
        Debug::log(ERR, "auth: {} for {}", m_sConversationState.failText, pamModule);
        return false;
    }

    m_sConversationState.failText = "Successfully authenticated";
    Debug::log(LOG, "auth: authenticated for {}", pamModule);

    return true;
}

void CPam::waitForInput() {
    std::unique_lock<std::mutex> lk(m_sConversationState.inputMutex);
    m_bBlockInput                          = false;
    m_sConversationState.waitingForPamAuth = false;

    if (!m_sConversationState.input.empty()) {
        m_bBlockInput = true;
        return;
    }

    m_sConversationState.inputRequested = true;
    m_sConversationState.inputSubmittedCondition.wait(lk, [this] {
        return !m_sConversationState.inputRequested || g_pHyprlock->m_bTerminate;
    });
    m_bBlockInput = true;
}

void CPam::handleInput(const std::string& input) {
    std::unique_lock<std::mutex> lk(m_sConversationState.inputMutex);

    m_sConversationState.input = input;

    if (m_sConversationState.inputRequested) {
        m_sConversationState.inputRequested    = false;
        m_sConversationState.waitingForPamAuth = true;
        m_sConversationState.inputSubmittedCondition.notify_all();
    }
}

void CPam::wake() {
    std::unique_lock<std::mutex> lk(m_sConversationState.inputMutex);
    if (m_bWaitingForInitialInteraction && m_sConversationState.inputRequested) {
        m_sConversationState.input             = "";
        m_sConversationState.inputRequested    = false;
        m_sConversationState.waitingForPamAuth = true;
        m_sConversationState.inputSubmittedCondition.notify_all();
    }
}

std::optional<std::string> CPam::getLastFailText() {
    return m_sConversationState.failText.empty() ? std::nullopt : std::optional(m_sConversationState.failText);
}

std::optional<std::string> CPam::getLastPrompt() {
    return m_sConversationState.prompt.empty() ? std::nullopt : std::optional(m_sConversationState.prompt);
}

bool CPam::checkWaiting() {
    if (m_bWaitingForInitialInteraction)
        return false;
    return m_bBlockInput || m_sConversationState.waitingForPamAuth;
}

bool CPam::wantsUserInput() {
    return m_sConversationState.inputRequested;
}

void CPam::terminate() {
    m_sConversationState.inputSubmittedCondition.notify_all();
    if (m_thread.joinable())
        m_thread.join();
}

void CPam::resetConversation() {
    m_sConversationState.input             = "";
    m_sConversationState.waitingForPamAuth = false;
    m_sConversationState.inputRequested    = false;
    m_sConversationState.failTextFromPam   = false;
}
