/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "mc_send_adapter_test.h"
#include "mc_command_factory.h"
#include "mc_connect_manager.h"
#include "ble_send_manager.h"
#include <atomic>
#include <chrono>
#include <shared_mutex>
#include <thread>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace MechBodyController {

namespace {
// Mirrors the file-local ERROR_NO_LISTENERS in services/src/ble_send_manager.cpp;
// it is not defined in bluetooth_errorcode.h.
constexpr int32_t TEST_ERROR_NO_LISTENERS = -10001;
constexpr int32_t WAIT_POLL_INTERVAL_MS = 5;

size_t GetBleListenerCount()
{
    auto &manager = BleSendManager::GetInstance();
    std::lock_guard<std::mutex> lock(manager.bleReceviceMutex_);
    return manager.bleReceviceListeners_.size();
}

size_t GetPendingRequestCount(const std::shared_ptr<TransportSendAdapter> &adapter)
{
    std::unique_lock<std::shared_mutex> lock(adapter->responseMutex_);
    return adapter->pendingRequests_.size();
}

template<typename Predicate>
bool WaitUntil(Predicate predicate, int32_t timeoutMs = 1000)
{
    auto start = std::chrono::steady_clock::now();
    while (!predicate()) {
        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsedMs > timeoutMs) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_POLL_INTERVAL_MS));
    }
    return true;
}

class CountingMechEventListener : public IMechEventListener {
public:
    void MechAttitudeNotify(const std::shared_ptr<CommonRegisterMechPositionInfoCmd> &) override {}
    void MechButtonEventNotify(const std::shared_ptr<CommonRegisterMechKeyEventCmd> &) override
    {
        buttonEventCount_.fetch_add(1);
    }
    void MechParamNotify(const std::shared_ptr<CommonRegisterMechStateInfoCmd> &) override {}
    void MechGenericEventNotify(const std::shared_ptr<NormalRegisterMechGenericEventCmd> &) override {}
    void MechCliffInfoNotify(const std::shared_ptr<RegisterMechCliffInfoCmd> &) override {}
    void MechObstacleInfoNotify(const std::shared_ptr<RegisterMechObstacleInfoCmd> &) override {}
    void MechExecutionResultNotify(const std::shared_ptr<RegisterMechControlResultCmd> &) override {}
    void MechWheelZoomNotify(const std::shared_ptr<RegisterMechWheelDataCmd> &) override {}
    void MechTrackingStatusNotify(const std::shared_ptr<CommonRegisterMechTrackingEnableCmd> &) override {}

    std::atomic<int32_t> buttonEventCount_ {0};
};

class CountingCommand : public CommandBase {
public:
    std::shared_ptr<MechDataBuffer> Marshal() const override
    {
        return nullptr;
    }

    void TriggerResponse(std::shared_ptr<MechDataBuffer>) override
    {
        responseCount_.fetch_add(1);
    }

    std::atomic<int32_t> responseCount_ {0};
    std::atomic<int32_t> timeoutCount_ {0};
    std::atomic<int32_t> timeoutResetCount_ {0};
};
} // namespace

std::shared_ptr<TransportSendAdapter> TransportSendAdapterTest::sendAdapter_ = nullptr;

void TransportSendAdapterTest::SetUpTestCase()
{
    sendAdapter_ = std::make_shared<TransportSendAdapter>();
}

void TransportSendAdapterTest::TearDownTestCase()
{
    sendAdapter_ = nullptr;
}

void TransportSendAdapterTest::SetUp()
{
}

void TransportSendAdapterTest::TearDown()
{
}

/**
* @tc.name  : SendCommand_ShouldReturnError_WhenCommandIsNull
* @tc.number: TransportSendAdapter_Test_001
* @tc.desc  : Test SendCommand with null command
*/
HWTEST_F(TransportSendAdapterTest, SendCommand_ShouldReturnError_WhenCommandIsNull, TestSize.Level1)
{
    std::shared_ptr<CommandBase> cmd = nullptr;
    int32_t ret = sendAdapter_->SendCommand(cmd);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : SendCommand_ShouldReturnOK_WhenCommandIsValid
* @tc.number: TransportSendAdapter_Test_002
* @tc.desc  : Test SendCommand when command is valid
*/
HWTEST_F(TransportSendAdapterTest, SendCommand_ShouldReturnOK_WhenCommandIsValid, TestSize.Level1)
{
    CommandFactory factory;
    auto cmd = factory.CreateGetMechCameraTrackingLayoutCmd();
    int32_t ret = sendAdapter_->SendCommand(cmd);
    EXPECT_EQ(ret, ERR_OK);
}

/**
* @tc.name  : RegisterBluetoothListener_ShouldReturnOK
* @tc.number: TransportSendAdapter_Test_003
* @tc.desc  : Test RegisterBluetoothListener
*/
HWTEST_F(TransportSendAdapterTest, RegisterBluetoothListener_ShouldReturnOK, TestSize.Level1)
{
    // Use an isolated adapter (skipInit) so the global test adapter is not affected.
    auto adapter = std::make_shared<TransportSendAdapter>(true);
    int32_t ret = adapter->RegisterBluetoothListener();
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_NE(adapter->receviceListener_, nullptr);

    // Side effect: the listener is actually registered in BleSendManager.
    int32_t unregisterRet = BleSendManager::GetInstance().UnRegisterTransportSendAdapter(
        adapter->receviceListener_);
    EXPECT_EQ(unregisterRet, ERR_OK);
    // Break the adapter<->listener shared_ptr cycle so the isolated adapter can be freed.
    adapter->receviceListener_ = nullptr;
}

/**
* @tc.name  : UnRegisterBluetoothListener_ShouldReturnOK
* @tc.number: TransportSendAdapter_Test_004
* @tc.desc  : Test UnRegisterBluetoothListener
*/
HWTEST_F(TransportSendAdapterTest, UnRegisterBluetoothListener_ShouldReturnOK, TestSize.Level1)
{
    auto adapter = std::make_shared<TransportSendAdapter>(true);
    ASSERT_EQ(adapter->receviceListener_, nullptr);

    // Branch 1: no listener -> BleSendManager registration table stays unchanged.
    size_t listenerCountBefore = GetBleListenerCount();
    int32_t ret = adapter->UnRegisterBluetoothListener();
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetBleListenerCount(), listenerCountBefore);

    // Branch 2: registered listener -> unregister actually removes it from BleSendManager.
    ASSERT_EQ(adapter->RegisterBluetoothListener(), ERR_OK);
    EXPECT_EQ(GetBleListenerCount(), listenerCountBefore + 1);
    EXPECT_EQ(adapter->UnRegisterBluetoothListener(), ERR_OK);
    EXPECT_EQ(GetBleListenerCount(), listenerCountBefore);
    // Break the adapter<->listener shared_ptr cycle so the isolated adapter can be freed.
    adapter->receviceListener_ = nullptr;
}

/**
* @tc.name  : UnRegisterBluetoothListener_ShouldReturnOK_AfterRegister
* @tc.number: TransportSendAdapter_Test_005
* @tc.desc  : Test UnRegisterBluetoothListener after register
*/
HWTEST_F(TransportSendAdapterTest, UnRegisterBluetoothListener_ShouldReturnOK_AfterRegister, TestSize.Level1)
{
    // Given: 使用独立适配器注册listener
    auto adapter = std::make_shared<TransportSendAdapter>(true);
    int32_t ret = adapter->RegisterBluetoothListener();
    EXPECT_EQ(ret, ERR_OK);
    auto listener = adapter->receviceListener_;
    ASSERT_NE(listener, nullptr);

    // When: 注销listener
    ret = adapter->UnRegisterBluetoothListener();

    // Then: 返回成功，且listener已从BleSendManager移除
    EXPECT_EQ(ret, ERR_OK);
    int32_t unregisterRet = BleSendManager::GetInstance().UnRegisterTransportSendAdapter(listener);
    EXPECT_EQ(unregisterRet, TEST_ERROR_NO_LISTENERS);
    // Break the adapter<->listener shared_ptr cycle so the isolated adapter can be freed.
    adapter->receviceListener_ = nullptr;
}

/**
* @tc.name  : DiscardExpiredData_ShouldReturnFalse_WhenTimestampIsZero
* @tc.number: TransportSendAdapter_Test_006
* @tc.desc  : Test DiscardExpiredData when timestamp is zero
*/
HWTEST_F(TransportSendAdapterTest, DiscardExpiredData_ShouldReturnFalse_WhenTimestampIsZero, TestSize.Level1)
{
    CommandFactory factory;
    auto cmd = factory.CreateGetMechCameraTrackingLayoutCmd();
    cmd->SetTimestamp(0);
    bool result = sendAdapter_->DiscardExpiredData(cmd);
    EXPECT_EQ(result, false);
}

/**
* @tc.name  : DiscardExpiredData_ShouldReturnFalse_WhenDataIsNotExpired
* @tc.number: TransportSendAdapter_Test_007
* @tc.desc  : Test DiscardExpiredData when data is not expired
*/
HWTEST_F(TransportSendAdapterTest, DiscardExpiredData_ShouldReturnFalse_WhenDataIsNotExpired, TestSize.Level1)
{
    CommandFactory factory;
    auto cmd = factory.CreateGetMechCameraTrackingLayoutCmd();
    auto nowUs = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    cmd->SetTimestamp(nowUs - 10000); // 10ms ago, less than 70ms threshold
    bool result = sendAdapter_->DiscardExpiredData(cmd);
    EXPECT_EQ(result, false);
}

/**
* @tc.name  : DiscardExpiredData_ShouldReturnTrue_WhenDataIsExpired
* @tc.number: TransportSendAdapter_Test_008
* @tc.desc  : Test DiscardExpiredData when data is expired
*/
HWTEST_F(TransportSendAdapterTest, DiscardExpiredData_ShouldReturnTrue_WhenDataIsExpired, TestSize.Level1)
{
    CommandFactory factory;
    auto cmd = factory.CreateGetMechCameraTrackingLayoutCmd();
    auto nowUs = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    cmd->SetTimestamp(nowUs - 100000); // 100ms ago, more than 70ms threshold
    bool result = sendAdapter_->DiscardExpiredData(cmd);
    EXPECT_EQ(result, true);
}

/**
* @tc.name  : OnReceive_ShouldReturnError_WhenDataBufferIsNull
* @tc.number: TransportSendAdapter_Test_009
* @tc.desc  : Test OnReceive when dataBuffer is null
*/
HWTEST_F(TransportSendAdapterTest, OnReceive_ShouldReturnError_WhenDataBufferIsNull, TestSize.Level1)
{
    std::shared_ptr<MechDataBuffer> dataBuffer = nullptr;
    int32_t ret = sendAdapter_->OnReceive(true, 0, dataBuffer);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : OnReceive_ShouldReturnOK_WhenIsAckIsFalseAndCmdIsNull
* @tc.number: TransportSendAdapter_Test_010
* @tc.desc  : Test OnReceive when isAck is false and cmd is null
*/
HWTEST_F(TransportSendAdapterTest, OnReceive_ShouldReturnOK_WhenIsAckIsFalseAndCmdIsNull, TestSize.Level1)
{
    auto listener = std::make_shared<CountingMechEventListener>();
    auto &subscriptionCenter = SubscriptionCenter::GetInstance();
    ASSERT_EQ(subscriptionCenter.Subscribe(CMD_TYPE_BUTTON_EVENT_NOTIFY, listener), ERR_OK);

    // Empty buffer -> CommandFactory::CreateFromData returns nullptr.
    auto dataBuffer = std::make_shared<MechDataBuffer>(10);
    int32_t ret = sendAdapter_->OnReceive(false, 0, dataBuffer);
    EXPECT_EQ(ret, ERR_OK);

    // CreateFromData returning nullptr makes OnReceive return synchronously before any
    // task is posted, so no notification can be delivered; no sleep is needed.
    EXPECT_EQ(listener->buttonEventCount_.load(), 0);
    ASSERT_EQ(subscriptionCenter.UnSubscribe(CMD_TYPE_BUTTON_EVENT_NOTIFY, listener), ERR_OK);
}

/**
* @tc.name  : OnReceive_ShouldReturnOK_WhenIsAckIsTrue
* @tc.number: TransportSendAdapter_Test_011
* @tc.desc  : Test OnReceive when isAck is true
*/
HWTEST_F(TransportSendAdapterTest, OnReceive_ShouldReturnOK_WhenIsAckIsTrue, TestSize.Level1)
{
    // Given: 预置seqNo对应的待处理请求，用于观察应答路径的副作用
    constexpr uint16_t seqNo = 0xA001;
    auto cmd = std::make_shared<CountingCommand>();
    ASSERT_EQ(sendAdapter_->PushResponseTask(cmd, seqNo), ERR_OK);
    ASSERT_EQ(sendAdapter_->GetCmdBySeqNo(seqNo), cmd);

    // When: 收到应答
    auto dataBuffer = std::make_shared<MechDataBuffer>(10);
    int32_t ret = sendAdapter_->OnReceive(true, seqNo, dataBuffer);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 应答任务被异步执行，命令被触发且从pendingRequests_移除
    ASSERT_TRUE(WaitUntil([&cmd] { return cmd->responseCount_.load() == 1; }));
    EXPECT_EQ(cmd->responseCount_.load(), 1);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(seqNo), nullptr);
}

/**
* @tc.name  : BleReceviceListenerImpl_OnReceive_ShouldReturnError_WhenDataIsInvalid
* @tc.number: TransportSendAdapter_Test_012
* @tc.desc  : Test BleReceviceListenerImpl::OnReceive with invalid data
*/
HWTEST_F(TransportSendAdapterTest, BleReceviceListenerImpl_OnReceive_InvalidData, TestSize.Level1)
{
    BleReceviceListenerImpl listener(sendAdapter_);
    uint8_t* data = nullptr;
    int32_t ret = listener.OnReceive(data, 0);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : BleReceviceListenerImpl_OnReceive_ShouldReturnError_WhenDataLengthIsZero
* @tc.number: TransportSendAdapter_Test_013
* @tc.desc  : Test BleReceviceListenerImpl::OnReceive with zero length
*/
HWTEST_F(TransportSendAdapterTest, BleReceviceListenerImpl_OnReceive_ZeroLength, TestSize.Level1)
{
    BleReceviceListenerImpl listener(sendAdapter_);
    uint8_t data[10] = {0};
    int32_t ret = listener.OnReceive(data, 0);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : BleReceviceListenerImpl_OnReceive_ShouldReturnError_WhenDataLengthExceedsMax
* @tc.number: TransportSendAdapter_Test_014
* @tc.desc  : Test BleReceviceListenerImpl::OnReceive with excessive length
*/
HWTEST_F(TransportSendAdapterTest, BleReceviceListenerImpl_OnReceive_ExceedsMax, TestSize.Level1)
{
    BleReceviceListenerImpl listener(sendAdapter_);
    uint8_t data[300] = {0};
    int32_t ret = listener.OnReceive(data, 300);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : PushResponseTask_ShouldReturnError_WhenCommandIsNull
* @tc.number: TransportSendAdapter_Test_015
* @tc.desc  : Test PushResponseTask with null command
*/
HWTEST_F(TransportSendAdapterTest, PushResponseTask_ShouldReturnError_WhenCommandIsNull, TestSize.Level1)
{
    std::shared_ptr<CommandBase> cmd = nullptr;
    int32_t ret = sendAdapter_->PushResponseTask(cmd, 0);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : SendCommand_ShouldHandleMultipleCommands
* @tc.number: TransportSendAdapter_Test_016
* @tc.desc  : Test SendCommand with multiple commands
*/
HWTEST_F(TransportSendAdapterTest, SendCommand_ShouldHandleMultipleCommands, TestSize.Level1)
{
    // Given: 创建多个命令
    CommandFactory factory;
    auto cmd1 = factory.CreateGetMechCameraTrackingLayoutCmd();
    auto cmd2 = factory.CreateGetMechCameraTrackingLayoutCmd();

    // When: 连续发送多个命令
    int32_t ret1 = sendAdapter_->SendCommand(cmd1);
    int32_t ret2 = sendAdapter_->SendCommand(cmd2);

    // Then: 验证所有命令发送成功
    EXPECT_EQ(ret1, ERR_OK);
    EXPECT_EQ(ret2, ERR_OK);
}

/**
* @tc.name  : SendCommand_WithDelay_ShouldReturnOK
* @tc.number: TransportSendAdapter_Test_017
* @tc.desc  : Test SendCommand with delay parameter
*/
HWTEST_F(TransportSendAdapterTest, SendCommand_WithDelay_ShouldReturnOK, TestSize.Level1)
{
    // Given: 创建命令
    CommandFactory factory;
    auto cmd = factory.CreateGetMechCameraTrackingLayoutCmd();

    // When: 发送带延迟的命令
    int32_t ret = sendAdapter_->SendCommand(cmd, 10);

    // Then: 验证命令发送成功
    EXPECT_EQ(ret, ERR_OK);
}

/**
* @tc.name  : ExeResponseTask_ShouldReturnError_WhenMechDataBufferIsNull
* @tc.number: TransportSendAdapter_Test_020
* @tc.desc  : Test ExeResponseTask with null mechDataBuffer
*/
HWTEST_F(TransportSendAdapterTest, ExeResponseTask_ShouldReturnError_WhenMechDataBufferIsNull, TestSize.Level1)
{
    std::shared_ptr<MechDataBuffer> mechDataBuffer = nullptr;
    int32_t ret = sendAdapter_->ExeResponseTask(0, mechDataBuffer);
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : ExeResponseTask_ShouldReturnOK_WhenSeqNoNotFound
* @tc.number: TransportSendAdapter_Test_021
* @tc.desc  : Test ExeResponseTask when seqNo is not found
*/
HWTEST_F(TransportSendAdapterTest, ExeResponseTask_ShouldReturnOK_WhenSeqNoNotFound, TestSize.Level1)
{
    // Given: 预置另一个seqNo的请求作为哨兵
    constexpr uint16_t pendingSeqNo = 0xA010;
    constexpr uint16_t notFoundSeqNo = 0xA011;
    auto cmd = std::make_shared<CountingCommand>();
    ASSERT_EQ(sendAdapter_->PushResponseTask(cmd, pendingSeqNo), ERR_OK);

    // When: 使用不存在的seqNo执行应答任务
    auto mechDataBuffer = std::make_shared<MechDataBuffer>(10);
    int32_t ret = sendAdapter_->ExeResponseTask(notFoundSeqNo, mechDataBuffer);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 未命中分支不触发命令、不删除其它请求
    EXPECT_EQ(cmd->responseCount_.load(), 0);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(pendingSeqNo), cmd);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(notFoundSeqNo), nullptr);

    sendAdapter_->RemoveRespTimeoutTask(pendingSeqNo);
}

/**
* @tc.name  : ExeRespTimeoutTask_ShouldReturnOK_WhenSeqNoNotFound
* @tc.number: TransportSendAdapter_Test_022
* @tc.desc  : Test ExeRespTimeoutTask when seqNo is not found
*/
HWTEST_F(TransportSendAdapterTest, ExeRespTimeoutTask_ShouldReturnOK_WhenSeqNoNotFound, TestSize.Level1)
{
    // Given: 预置另一个seqNo的请求，并设置超时回调计数
    constexpr uint16_t pendingSeqNo = 0xA020;
    constexpr uint16_t notFoundSeqNo = 0xA021;
    auto cmd = std::make_shared<CountingCommand>();
    cmd->SetTimeoutCallback([&cmd] { cmd->timeoutCount_.fetch_add(1); });
    ASSERT_EQ(sendAdapter_->PushResponseTask(cmd, pendingSeqNo), ERR_OK);

    // When: 使用不存在的seqNo执行超时任务
    int32_t ret = sendAdapter_->ExeRespTimeoutTask(notFoundSeqNo);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 未命中分支不触发超时回调、不删除其它请求
    EXPECT_EQ(cmd->timeoutCount_.load(), 0);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(pendingSeqNo), cmd);

    sendAdapter_->RemoveRespTimeoutTask(pendingSeqNo);
}

/**
* @tc.name  : ExeRespTimeoutResetTask_ShouldReturnOK_WhenSeqNoNotFound
* @tc.number: TransportSendAdapter_Test_023
* @tc.desc  : Test ExeRespTimeoutResetTask when seqNo is not found
*/
HWTEST_F(TransportSendAdapterTest, ExeRespTimeoutResetTask_ShouldReturnOK_WhenSeqNoNotFound, TestSize.Level1)
{
    // Given: 预置另一个seqNo的请求，并设置超时重置回调计数
    constexpr uint16_t pendingSeqNo = 0xA030;
    constexpr uint16_t notFoundSeqNo = 0xA031;
    auto cmd = std::make_shared<CountingCommand>();
    cmd->SetTimeoutResetCallback([&cmd] { cmd->timeoutResetCount_.fetch_add(1); });
    ASSERT_EQ(sendAdapter_->PushResponseTask(cmd, pendingSeqNo), ERR_OK);

    // When: 使用不存在的seqNo执行超时重置任务
    int32_t ret = sendAdapter_->ExeRespTimeoutResetTask(notFoundSeqNo);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 未命中分支不触发重置回调（命中分支会触发同一回调）
    EXPECT_EQ(cmd->timeoutResetCount_.load(), 0);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(pendingSeqNo), cmd);

    sendAdapter_->RemoveRespTimeoutTask(pendingSeqNo);
}

/**
* @tc.name  : RemoveRespTimeoutTask_ShouldReturnOK_WhenSeqNoNotFound
* @tc.number: TransportSendAdapter_Test_024
* @tc.desc  : Test RemoveRespTimeoutTask when seqNo is not found
*/
HWTEST_F(TransportSendAdapterTest, RemoveRespTimeoutTask_ShouldReturnOK_WhenSeqNoNotFound, TestSize.Level1)
{
    // Given: 预置另一个seqNo的请求作为哨兵
    constexpr uint16_t pendingSeqNo = 0xA040;
    constexpr uint16_t notFoundSeqNo = 0xA041;
    auto cmd = std::make_shared<CountingCommand>();
    ASSERT_EQ(sendAdapter_->PushResponseTask(cmd, pendingSeqNo), ERR_OK);

    // When: 使用不存在的seqNo移除超时任务
    int32_t ret = sendAdapter_->RemoveRespTimeoutTask(notFoundSeqNo);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 未命中分支不删除其它请求；命中分支会删除目标请求
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(pendingSeqNo), cmd);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(notFoundSeqNo), nullptr);
    EXPECT_EQ(sendAdapter_->RemoveRespTimeoutTask(pendingSeqNo), ERR_OK);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(pendingSeqNo), nullptr);
}

/**
* @tc.name  : SendCommand_ShouldNotPushResponseTask_WhenBleNotConnected
* @tc.number: TransportSendAdapter_Test_025
* @tc.desc  : Test SendCommand returns OK but does not register a response task when BLE is disconnected
*/
HWTEST_F(TransportSendAdapterTest, SendCommand_ShouldNotPushResponseTask_WhenBleNotConnected, TestSize.Level1)
{
    // Given: 创建需要应答的命令
    CommandFactory factory;
    auto cmd = factory.CreateGetMechCameraTrackingLayoutCmd();
    ASSERT_NE(cmd, nullptr);
    ASSERT_TRUE(cmd->NeedResponse());

    const bool previousBleStatus = MechConnectManager::GetInstance().GetLocalDeviceBleStatus();
    MechConnectManager::GetInstance().UpdateBleStatus(false);
    size_t pendingBefore = GetPendingRequestCount(sendAdapter_);

    // When: BLE未连接时发送命令
    int32_t ret = sendAdapter_->SendCommand(cmd);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 异步任务在BLE状态检查处提前返回，不会登记应答请求。
    // 投递栅栏任务：sendEventHandler_ 按 FIFO 执行，栅栏完成即证明先前的 sendTask 已运行，
    // 避免固定 sleep 导致“任务还没执行所以断言空过”。
    std::atomic<bool> sendTaskDrained {false};
    bool barrierPosted = false;
    if (sendAdapter_->sendEventHandler_ != nullptr) {
        sendAdapter_->sendEventHandler_->PostTask([&sendTaskDrained]() { sendTaskDrained = true; }, 0);
        barrierPosted = true;
    }
    EXPECT_TRUE(barrierPosted);
    if (barrierPosted) {
        EXPECT_TRUE(WaitUntil([&sendTaskDrained]() { return sendTaskDrained.load(); }));
    }
    EXPECT_EQ(GetPendingRequestCount(sendAdapter_), pendingBefore);

    MechConnectManager::GetInstance().UpdateBleStatus(previousBleStatus);
}

/**
* @tc.name  : BleReceviceListenerImpl_OnReceive_ShouldReturnOK_WhenDataIsValid
* @tc.number: TransportSendAdapter_Test_026
* @tc.desc  : Test BleReceviceListenerImpl::OnReceive with valid data that passes Validate and memcpy
*/
HWTEST_F(TransportSendAdapterTest, BleReceviceListenerImpl_OnReceive_ValidData, TestSize.Level1)
{
    BleReceviceListenerImpl listener(sendAdapter_);
    uint8_t data[10] = {0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0D, 0x01, 0x02};
    int32_t ret = listener.OnReceive(data, sizeof(data));
    EXPECT_EQ(ret, INVALID_PARAMETERS_ERR);
}

/**
* @tc.name  : OnReceive_ShouldReturnOK_WhenIsAckFalseAndCmdIsValid
* @tc.number: TransportSendAdapter_Test_027
* @tc.desc  : Test OnReceive when isAck is false and cmd is not null (valid notification command)
*/
HWTEST_F(TransportSendAdapterTest, OnReceive_ShouldReturnOK_WhenIsAckFalseAndCmdIsValid, TestSize.Level1)
{
    auto listener = std::make_shared<CountingMechEventListener>();
    auto &subscriptionCenter = SubscriptionCenter::GetInstance();
    ASSERT_EQ(subscriptionCenter.Subscribe(CMD_TYPE_BUTTON_EVENT_NOTIFY, listener), ERR_OK);

    // Construct data buffer with cmdSet=0x02, cmdId=0x40 (CMD_TYPE_BUTTON_EVENT_NOTIFY)
    // plus enough bytes for Unmarshal (RPT_SIZE=8, need Size >= 10)
    auto dataBuffer = std::make_shared<MechDataBuffer>(20);
    dataBuffer->AppendUint8(0x02); // cmdSet
    dataBuffer->AppendUint8(0x40); // cmdId
    dataBuffer->AppendUint8(0x00); // stickX low
    dataBuffer->AppendUint8(0x00); // stickX high
    dataBuffer->AppendUint8(0x00); // stickY low
    dataBuffer->AppendUint8(0x00); // stickY high
    dataBuffer->AppendUint8(0x00); // zoomX low
    dataBuffer->AppendUint8(0x00); // zoomX high
    dataBuffer->AppendUint8(0x00); // keyEvent
    dataBuffer->AppendUint8(0x00); // reserved
    int32_t ret = sendAdapter_->OnReceive(false, 1, dataBuffer);
    EXPECT_EQ(ret, ERR_OK);

    // Side effect: the parsed command is delivered to the subscribed listener.
    ASSERT_TRUE(WaitUntil([&listener] { return listener->buttonEventCount_.load() == 1; }));
    EXPECT_EQ(listener->buttonEventCount_.load(), 1);
    ASSERT_EQ(subscriptionCenter.UnSubscribe(CMD_TYPE_BUTTON_EVENT_NOTIFY, listener), ERR_OK);
}

/**
* @tc.name  : OnReceive_ShouldReturnOK_WhenIsAckTrueAndEventHandlerIsValid
* @tc.number: TransportSendAdapter_Test_030
* @tc.desc  : Test OnReceive when isAck is true and recvEventHandler_ is valid
*/
HWTEST_F(TransportSendAdapterTest, OnReceive_ShouldReturnOK_WhenIsAckTrueAndEventHandlerIsValid, TestSize.Level1)
{
    // Given: 预置seqNo对应的待处理请求
    constexpr uint16_t seqNo = 0xA002;
    auto cmd = std::make_shared<CountingCommand>();
    ASSERT_EQ(sendAdapter_->PushResponseTask(cmd, seqNo), ERR_OK);
    ASSERT_EQ(sendAdapter_->GetCmdBySeqNo(seqNo), cmd);

    // When: 收到应答
    auto dataBuffer = std::make_shared<MechDataBuffer>(10);
    int32_t ret = sendAdapter_->OnReceive(true, seqNo, dataBuffer);
    EXPECT_EQ(ret, ERR_OK);

    // Then: 应答处理任务被投递并消费该请求
    ASSERT_TRUE(WaitUntil([&cmd] { return cmd->responseCount_.load() == 1; }));
    EXPECT_EQ(cmd->responseCount_.load(), 1);
    EXPECT_EQ(sendAdapter_->GetCmdBySeqNo(seqNo), nullptr);
}

/**
* @tc.name  : CreateResponseSeqNo_ShouldResetToZero_WhenSeqNoReachesMax
* @tc.number: TransportSendAdapter_Test_031
* @tc.desc  : Test CreateResponseSeqNo to ensure seqNo resets to 0 when lastSeqNo_ reaches UINT16_MAX
*/
HWTEST_F(TransportSendAdapterTest, CreateResponseSeqNo_ShouldResetToZero_WhenSeqNoReachesMax, TestSize.Level1)
{
    sendAdapter_->lastSeqNo_ = UINT16_MAX;
    uint16_t seqNo = sendAdapter_->CreateResponseSeqNo();
    EXPECT_EQ(seqNo, 0);
    EXPECT_EQ(sendAdapter_->lastSeqNo_, 0);
}

/**
* @tc.name  : CreateResponseSeqNo_ShouldIncrement_WhenSeqNoIsBelowMax
* @tc.number: TransportSendAdapter_Test_032
* @tc.desc  : Test CreateResponseSeqNo to ensure seqNo increments when lastSeqNo_ is below UINT16_MAX
*/
HWTEST_F(TransportSendAdapterTest, CreateResponseSeqNo_ShouldIncrement_WhenSeqNoIsBelowMax, TestSize.Level1)
{
    sendAdapter_->lastSeqNo_ = 100;
    uint16_t seqNo = sendAdapter_->CreateResponseSeqNo();
    EXPECT_EQ(seqNo, 101);
}

} // namespace MechBodyController
} // namespace OHOS