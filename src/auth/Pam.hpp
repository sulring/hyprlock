#pragma once

#include "Auth.hpp"

#include <optional>
#include <string>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <thread>

class CPam : public IAuthImplementation {
  public:
    struct SPamConversationState {
        std::string             input    = "";
        std::string             prompt   = "";
        std::string             failText = "";

        std::mutex              inputMutex;
        std::condition_variable inputSubmittedCondition;

        bool                    waitingForPamAuth   = false;
        bool                    inputRequested      = false;
        bool                    failTextFromPam     = false;
        bool                    shouldTerminate     = false;
        bool                    skipYubikey         = false;
        bool                    yubikeySkipped      = false;
        std::function<void()>   waitForInput        = []() {};
    };

    CPam();

    void waitForInput();

    virtual ~CPam();
    virtual eAuthImplementations getImplType() {
        return AUTH_IMPL_PAM;
    }
    virtual void                       init();
    virtual void                       handleInput(const std::string& input);
    virtual void                       wake();
    virtual bool                       wantsUserInput();
    virtual bool                       checkWaiting();
    virtual std::optional<std::string> getLastFailText();
    virtual std::optional<std::string> getLastPrompt();
    virtual void                       terminate();

    bool                               m_bWaitingForInitialInteraction = true;

  private:
    std::thread           m_thread;
    SPamConversationState m_sConversationState;

    bool                  m_bBlockInput = true;

    std::string           m_sPamModule;
    std::string           m_sPamModulePassword;
    bool                  m_bUsePasswordModule = false;
    std::atomic<bool>     m_bCancelAuth{false};
    pthread_t             m_authThreadId;

    bool                  auth();
    void                  resetConversation();
};
