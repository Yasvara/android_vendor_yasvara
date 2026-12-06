#pragma once

#include <core/socket_handler.h>
#include <dpps_control_interface.h>

#include <string>

namespace yasvara_sdm {

// Clean-room open-source replacement for Qualcomm sdm::DppsControlImpl.
class YasDppsControl final : public sdm::DppsControlInterface {
 public:
  explicit YasDppsControl(sdm::SocketHandler *socket_handler);
  ~YasDppsControl() override;

  int On() override;
  int Off() override;
  int ApplyCommand(const std::string &command) override;

 private:
  void Init();
  void Clear();

  sdm::SocketHandler *socket_handler_ = nullptr;
  int sfd_ = -1;
};

}  // namespace yasvara_sdm
