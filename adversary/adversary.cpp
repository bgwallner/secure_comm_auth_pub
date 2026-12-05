// Copyright 2026 Bo-Göran Wallner
//
// Licensed under the MIT License (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://opensource.org/licenses/MIT
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <mqueue.h>
#include <string>
#include <termios.h>
#include <unistd.h>

#include "common.hpp"

class TerminalInput {
 public:
    bool enable_raw_mode() {
        if (!isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &original_) == -1) {
            return false;
        }

        termios raw = original_;
        raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) == -1) {
            return false;
        }

        active_ = true;
        return true;
    }

    ~TerminalInput() {
        if (active_) {
            tcsetattr(STDIN_FILENO, TCSANOW, &original_);
        }
    }

 private:
    termios original_{};
    bool active_{false};
};

int main() {
    mq_attr queue_attr{};
    queue_attr.mq_maxmsg = kMaxMessages;
    queue_attr.mq_msgsize = kMessageSize;

    const mqd_t mq = mq_open(kSenderToReceiverQueue.data(), O_CREAT | O_WRONLY,
                             kQueuePermissions, &queue_attr);
    if (mq == static_cast<mqd_t>(-1)) {
        perror("[Adversary] mq_open");
        return kNOT_OK;
    }

    TerminalInput terminal_input;
    if (!terminal_input.enable_raw_mode()) {
        perror("[Adversary] terminal input setup");
        mq_close(mq);
        return kNOT_OK;
    }

    std::cout << "[Adversary] Connected to sender-to-receiver channel.\n"
              << "[Adversary] Wait until the receiver is receiving periodic messages.\n"
              << "[Adversary] Press M to send a forged message, or Q to quit.\n";

    const std::string fake_payload = "Happy Eastern! //BG  ";
    uint8_t counter = 0;
    while (true) {
        char key{};
        if (read(STDIN_FILENO, &key, 1) != 1) {
            perror("[Adversary] read");
            break;
        }

        if (key == 'q' || key == 'Q') {
            std::cout << "\n[Adversary] Exiting.\n";
            break;
        }
        if (key != 'm' && key != 'M') {
            continue;
        }

        std::array<uint8_t, kBufferSize + kCmacSize> message;
        message.fill(0xFF);
        std::fill(message.begin() + kBufferSize, message.end(), 0x00);

        const size_t payload_size = std::min(fake_payload.size(), kBufferSize - 1);
        std::copy_n(fake_payload.begin(), payload_size, message.begin());
        message[kBufferSize - 1] = counter++;

        if (mq_send(mq, reinterpret_cast<const char*>(message.data()), message.size(), 0) == -1) {
            perror("[Adversary] mq_send");
            break;
        }

        std::cout << "[Adversary] Sent forged sender message with an invalid CMAC.\n"
                  << "[Adversary] Press M to send another, or Q to quit.\n";
    }

    mq_close(mq);
    return kOK;
}