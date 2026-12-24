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

#include "mechbody_controller_service.h"

#include "cJSON.h"
#include <string>
#include <vector>

#include "accesstoken_kit.h"
#include "ble_send_manager.h"
#include "load_mechbody_adapter.h"
#include "mechbody_controller_log.h"
#include "mechbody_controller_utils.h"
#include "mc_controller_manager.h"
#include "mc_controller_ipc_death_listener.h"
#include "mechbody_controller_ipc_interface_code.h"
#include "tokenid_kit.h"
#include "ipc_skeleton.h"
#include "hisysevent_utils.h"
#include "notification_utils.h"
#include "parameters.h"

using namespace OHOS::Security;
using namespace OHOS::Security::AccessToken;

uint64_t g_connectStartTime = 0;
namespace OHOS {
namespace MechBodyController {
namespace {
    const std::string TAG = "MechBodyControllerService";
    const std::string PERMISSION_NAME = "ohos.permission.CONNECT_MECHANIC_HARDWARE";
    static constexpr const char* START_REASON_RESTART = "restart";
}

MechBodyControllerService& MechBodyControllerService::GetInstance()
{
    static auto instance = new MechBodyControllerService();
    return *instance;
}

const bool REGISTER_RESULT =
        SystemAbility::MakeAndRegisterAbility(&MechBodyControllerService::GetInstance());

MechBodyControllerService::MechBodyControllerService() : SystemAbility(MECH_SERVICE_SA_ID, true)
{
}

MechBodyControllerService::~MechBodyControllerService()
{
    HILOGI("~MechBodyControllerService.");
}

void MechBodyControllerService::OnStart(const SystemAbilityOnDemandReason &startReason)
{
    // LCOV_EXCL_START
    HILOGI("MechBodyControllerService start.reason %{public}s, reasonId_:%{public}d",
        startReason.GetName().c_str(), startReason.GetId());
    bool res = Publish(this);
    if (!res) {
        HILOGE("MechBodyControllerService start failed.");
        return;
    }
    MechConnectManager::GetInstance().Init();
    {
        std::lock_guard<std::mutex> lock(motionManagersMutex);
        if (sendAdapter_ == nullptr) {
            sendAdapter_ = std::make_shared<TransportSendAdapter>();
            sendAdapter_->RegisterBluetoothListener();
        }
    }
    BleSendManager::GetInstance().Init();
#ifdef MECHBODY_CONTROLLER_EXTENDED
    MechbodyAdapterUtils::InitTrackingCore();
#endif
    if (startReason.GetName() == START_REASON_RESTART) {
        BleSendManager::GetInstance().CleanOldAssetsForMechbodyStart();
        BleSendManager::GetInstance().DelayedUnloadSystemAbility();
    }

    HILOGI("MechBodyControllerService start end.");
    // LCOV_EXCL_STOP
}

void MechBodyControllerService::OnStop()
{
    {
        std::lock_guard<std::mutex> lock(motionManagersMutex);
        if (sendAdapter_ != nullptr) {
            sendAdapter_->UnRegisterBluetoothListener();
            sendAdapter_ = nullptr;
        }
    }
    BleSendManager::GetInstance().UnInit();
    McCameraTrackingController::GetInstance().UnInit();
#ifdef MECHBODY_CONTROLLER_EXTENDED
    MechbodyAdapterUtils::Clear();
#endif
    MechConnectManager::GetInstance().UnInit();
}

int32_t MechBodyControllerService::RegisterAttachStateChangeCallback(const sptr<IRemoteObject> callback)
{
    // LCOV_EXCL_START
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    if (callback == nullptr) {
        HILOGE("callback is nullptr");
        return INVALID_REMOTE_OBJECT;
    }

    {
        std::lock_guard<std::mutex> lock(deviceAttachCallbackMutex);
        sptr <MechControllerIpcDeathListener> diedListener = new MechControllerIpcDeathListener();
        diedListener->tokenId_ = tokenId;
        diedListener->objectType_ = RemoteObjectType::DEVICE_ATTACH_CALLBACK;
        callback->AddDeathRecipient(diedListener);
        deviceAttachCallback_[tokenId] = callback;
        HILOGI("callback add success, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
        if (listener_ == nullptr) {
            listener_ = std::make_shared<MechConnectListenerImpl>();
            int32_t registerListenerResult = MechConnectManager::GetInstance().AddDeviceChangeListener(listener_);
            HILOGI("Register listener to MechConnectManager %{public}s, tokenId: %{public}s;",
                   registerListenerResult == ERR_OK ? "success" : "failed", GetAnonymUint32(tokenId).c_str());
            if (registerListenerResult != ERR_OK) {
                deviceAttachCallback_.erase(tokenId);
                return REGISTER_CALLBACK_FAILED;
            }
        } else {
            HILOGI("DeviceChangeListener has registered");
        }
    }
    HILOGI("end, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
    // LCOV_EXCL_STOP
}

int32_t MechBodyControllerService::UnRegisterAttachStateChangeCallback()
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    std::lock_guard<std::mutex> lock(deviceAttachCallbackMutex);
    if (deviceAttachCallback_.size() == 1 &&
        deviceAttachCallback_.find(tokenId) != deviceAttachCallback_.end()) {
        int32_t unRegisterResult = MechConnectManager::GetInstance().RemoveDeviceChangeListener(listener_);
        HILOGI("Unregister listener from MechConnectManager %{public}s, tokenId: %{public}s;",
               unRegisterResult == ERR_OK ? "success" : "failed", GetAnonymUint32(tokenId).c_str());
        if (unRegisterResult != ERR_OK) {
            return UNREGISTER_CALLBACK_FAILED;
        }
        listener_ = nullptr;
        deviceAttachCallback_.clear();
        HILOGI("Callback clean success, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    } else {
        deviceAttachCallback_.erase(tokenId);
        HILOGI("Callback remove success, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    }
    HILOGI("end, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
}

int32_t MechBodyControllerService::OnAttachStateChange(const AttachmentState &attachmentState,
                                                       const MechInfo &mechInfo)
{
    HILOGI("start, ori mech info: %{public}s", mechInfo.ToString().c_str());

    MechInfo updatedMechInfo;
    if (!MechConnectManager::GetInstance().GetMechBasicInfo(mechInfo.mechId, updatedMechInfo)) {
        HILOGE("get mechType by mechId failed, mechId: %{public}d", mechInfo.mechId);
        updatedMechInfo = mechInfo;
    }
    return NotifyAttachStateChangeToClients(attachmentState, updatedMechInfo);
}

bool MechBodyControllerService::SendAttachStateChangeToClient(uint32_t tokenId, const sptr<IRemoteObject> &callback,
                                                              const AttachmentState &attachmentState,
                                                              const MechInfo &mechInfo)
{
    HILOGI("start send callback data to tokenId: %{public}s; mech info: %{public}s, attachmentState: %{public}d",
        GetAnonymUint32(tokenId).c_str(),
        mechInfo.ToString().c_str(), static_cast<int32_t>(attachmentState));
    if (callback == nullptr) {
        HILOGE("Remote object is null");
        return false;
    }

    MessageParcel data;
    if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
        HILOGE("Write interface token failed, tokenId: %{public}s, mechId: %{public}d, event: %{public}s",
            GetAnonymUint32(tokenId).c_str(),
            mechInfo.mechId, mechInfo.ToString().c_str());
        return false;
    }
    if (!data.WriteInt32(static_cast<int32_t>(attachmentState))) {
        HILOGE("Write mechId failed, tokenId: %{public}s, mechId: %{public}d, attachmentState: %{public}d",
            GetAnonymUint32(tokenId).c_str(),
            mechInfo.mechId, static_cast<int32_t>(attachmentState));
        return false;
    }
    if (!data.WriteParcelable(&mechInfo)) {
        HILOGE("Write state failed");
        return false;
    }

    MessageParcel reply;
    MessageOption option(MessageOption::TF_ASYNC);
    int32_t error =
        callback->SendRequest(static_cast<uint32_t>(IMechBodyControllerCode::ATTACH_STATE_CHANGE_CALLBACK),
        data, reply, option);
    HILOGI("Send callback data %{public}s, result code: %{public}d",
        error == ERR_NONE ? "success" : "failed", error);
    return error == ERR_NONE;
}

int32_t MechBodyControllerService::NotifyAttachStateChangeToClients(const AttachmentState &attachmentState,
                                                                    const MechInfo &mechInfo)
{
    std::vector<std::pair<uint32_t, sptr<IRemoteObject>>> callbacks;
    {
        std::lock_guard<std::mutex> lock(deviceAttachCallbackMutex);
        callbacks.reserve(deviceAttachCallback_.size());
        for (const auto &item : deviceAttachCallback_) {
            callbacks.emplace_back(item.first, item.second);
        }
    }
    size_t failCount = 0;
    for (const auto &item : callbacks) {
        if (!SendAttachStateChangeToClient(item.first, item.second, attachmentState, mechInfo)) {
            failCount++;
        }
    }
    HILOGI("end, total=%{public}zu, fail=%{public}zu", callbacks.size(), failCount);
    return (failCount == callbacks.size()) ? SEND_CALLBACK_INFO_FAILED : ERR_OK;
}

int32_t MechBodyControllerService::SetUserOperation(const std::shared_ptr<Operation> &operation,
                                                    const std::string &mac, const std::string &param)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!operation) {
        HILOGE("operation is null.");
        return INVALID_PARAMETERS_ERR;
    }
    HILOGI("start,tokenId: %{public}s; user operation: %{public}d; mac: %{public}s;",
           GetAnonymUint32(tokenId).c_str(), static_cast<int32_t>(*operation),
           GetAnonymStr(mac).c_str());
    int32_t ret = Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, PERMISSION_NAME);
    if (ret != Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        HILOGE("%{public}s: PERMISSION_DENIED", PERMISSION_NAME.c_str());
        return PERMISSION_DENIED;
    }
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    cJSON *rootValue = cJSON_Parse(param.c_str());
    if (rootValue == nullptr) {
        HILOGE("Parse param json error.");
        return INVALID_PARAMETERS_ERR;
    }
    cJSON *deviceNameJson = cJSON_GetObjectItemCaseSensitive(rootValue, "device_name");
    if (deviceNameJson == nullptr || !cJSON_IsString(deviceNameJson) || (deviceNameJson->valuestring == nullptr)) {
        cJSON_Delete(rootValue);
        HILOGE("Parse deviceName error.");
        return INVALID_PARAMETERS_ERR;
    }
    std::string deviceName = deviceNameJson->valuestring;
    cJSON *deviceIdentifierJson = cJSON_GetObjectItemCaseSensitive(rootValue, "identifier");
    uint32_t deviceIdentifier = 0x00000000;
    if (deviceIdentifierJson != nullptr && cJSON_IsString(deviceIdentifierJson) &&
        deviceIdentifierJson->valuestring != nullptr) {
        char *endPtr = nullptr;
        errno = 0;
        unsigned long val = strtoul(deviceIdentifierJson->valuestring, &endPtr, 16);
        if (errno == 0 && endPtr != deviceIdentifierJson->valuestring && *endPtr == '\0') {
            deviceIdentifier = static_cast<uint32_t>(val);
            HILOGI("device first connect.");
        } else {
            HILOGE("Invalid identifier string: %s", deviceIdentifierJson->valuestring);
        }
    }
    cJSON_Delete(rootValue);
    g_connectStartTime = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()).time_since_epoch().count());
    BleSendManager::GetInstance().MechbodyConnect(mac, deviceName, deviceIdentifier);
    return ERR_OK;
}

int32_t MechBodyControllerService::OnDeviceConnected(
    int32_t mechId, bool isFirstConnect, const uint32_t &deviceIdentifier)
{
    HILOGI("enter. mechId %{public}d", mechId);
    NotifyConnectRequestResult(mechId);
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty() || motionManagers_.find(mechId) == motionManagers_.end()) {
        HILOGI("create new. mechId %{public}d", mechId);
        if (sendAdapter_ == nullptr) {
            sendAdapter_ = std::make_shared<TransportSendAdapter>();
            sendAdapter_->RegisterBluetoothListener();
        }
        std::shared_ptr<MotionManager> manager =
            std::make_shared<MotionManager>(sendAdapter_, mechId, isFirstConnect, deviceIdentifier);
        int32_t result = manager->Init();
        MechkitControlInfo controlInfo = {0};
        if (result == MECH_CONNECT_FAILED) {
            controlInfo.connectCode = static_cast<uint32_t>(MECH_CONNECT_FAILED);
            HisyseventUtils::DoReportMechkitControlStatisticEvent(controlInfo);
            return MECH_CONNECT_FAILED;
        }
        uint64_t succConnectTime = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now()).time_since_epoch().count());
        if (succConnectTime > g_connectStartTime) {
            uint32_t delayTime = static_cast<uint32_t>(succConnectTime - g_connectStartTime);
            manager->SetDfxConnectDelay(delayTime);
        }
        manager->RegisterEventListener();
        manager->RegisterAbilityStateChangeListener();
        motionManagers_[mechId] = manager;

        // init TrackingEnabled from last time, default false
        std::string isTrackingEnabled = OHOS::system::GetParameter(PARAM_TRACKING_ENABLED, "0");
        bool isEnabled = isTrackingEnabled == "1";
        manager->SetMechCameraTrackingEnabled(isEnabled);
        if (isEnabled) {
            uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
            JudgeAppEnableSwitchAndReportFocustrackingStartEvent(tokenId);
        }
    }

    HILOGI("end");
    return ERR_OK;
}

void MechBodyControllerService::NotifyConnectRequestResult(int32_t mechId)
{
    MechInfo mechInfo;
    if (!MechConnectManager::GetInstance().GetMechBasicInfo(mechId, mechInfo)) {
        return;
    }
    std::lock_guard<std::mutex> lock(connectRequestMutex_);
    auto reqIt = connectRequests_.find(mechInfo.mac);
    if (reqIt != connectRequests_.end()) {
        uint32_t tokenId = reqIt->second.first;
        std::string cmdId = reqIt->second.second;
        connectRequests_.erase(reqIt);
        NotifyConnectResult(tokenId, cmdId, AttachmentState::ATTACHED, mechInfo);
    }
}

int32_t MechBodyControllerService::OnDeviceDisconnected(int32_t mechId)
{
    HILOGI("enter. mechId %{public}d", mechId);
    NotificationUtils::CancelNotification(NotificationType::NOTIFICATION_TYPE_CONNECTED_CAPSULE);
    NotifyBatteryUnavailableOnDisconnect(mechId);
    {
        std::lock_guard<std::mutex> lock(disconnectRequestMutex_);
        auto reqIt = disconnectRequests_.find(mechId);
        if (reqIt != disconnectRequests_.end()) {
            uint32_t tokenId = reqIt->second.first;
            std::string cmdId = reqIt->second.second;
            disconnectRequests_.erase(reqIt);
            NotifyOperationResult(tokenId, cmdId, ExecResult::COMPLETED);
        }
    }
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        HILOGD("motionManagers_ is empty.");
        return ERR_OK;
    }
    auto it = motionManagers_.find(mechId);
    if (it != motionManagers_.end()) {
        HILOGD("find to erase.");
        if (it->second != nullptr) {
            it->second->UnRegisterNotifyEvent();
            it->second->UnRegisterAbilityStateChangeListener();
        }
        it->second = nullptr;
        motionManagers_.erase(it);
    }
    return ERR_OK;
}

void MechBodyControllerService::NotifyBatteryUnavailableOnDisconnect(int32_t mechId)
{
    std::vector<std::pair<uint32_t, sptr<IRemoteObject>>> disconnectedCallbacks;
    {
        std::lock_guard<std::mutex> lock(batteryLevelCallbackMutex_);
        if (!batteryLevelCallback_.empty()) {
            HILOGI("mechId: %{public}d, callback count: %{public}zu",
                mechId, batteryLevelCallback_.size());
            for (const auto &it : batteryLevelCallback_) {
                disconnectedCallbacks.emplace_back(it.first, it.second);
            }
            batteryLevelCallback_.clear();
        }
    }
    for (const auto &cb : disconnectedCallbacks) {
        NotifyBatteryLevelChangeToToken(cb.first, cb.second, mechId, -1, false);
    }
}

int32_t MechBodyControllerService::CleanMotionManagers()
{
    HILOGI("Clean motionManagers");
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    motionManagers_.clear();
    return ERR_OK;
}

int32_t MechBodyControllerService::GetAttachedDevices(std::set<MechInfo> &mechInfo)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    if (!MechConnectManager::GetInstance().GetConnectMechList(mechInfo)) {
        mechInfo.clear();
        HILOGE("Get attached devices failed.");
    }
    HILOGI("end, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
}

std::string MechBodyControllerService::GetAppNameByTokenId(uint32_t tokenId)
{
    int getInfoRes;
    std::string processName = "";
    AccessToken::ATokenTypeEnum tokenType = AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (tokenType != ATokenTypeEnum::TOKEN_NATIVE) {
        AccessToken::HapTokenInfo callingTokenInfo;
        getInfoRes = AccessTokenKit::GetHapTokenInfo(tokenId, callingTokenInfo);
        if (getInfoRes != 0) {
            HILOGE("getHapInfoRes failed, res: %{public}d",
                getInfoRes);
            return processName;
        }
        processName = callingTokenInfo.bundleName;
    } else {
        AccessToken::NativeTokenInfo callingTokenInfo;
        getInfoRes = AccessTokenKit::GetNativeTokenInfo(tokenId, callingTokenInfo);
        if (getInfoRes != 0) {
            HILOGE("getNativeInfoRes failed, res: %{public}d",
                getInfoRes);
            return processName;
        }
        processName = callingTokenInfo.processName;
    }
    return processName;
}

void MechBodyControllerService::JudgeDeviceEnableSwitchAndReportFocustrackingStartEvent(uint32_t tokenId)
{
    bool isTrackingEnabledDevice = false;
    MechBodyControllerService::GetInstance().GetTrackingEnabledDevice(isTrackingEnabledDevice);
    if (isTrackingEnabledDevice) {
        std::string processName = MechBodyControllerService::GetAppNameByTokenId(tokenId);
        HisyseventUtils::DotReportFocustrackingStartEvent(processName);
    } else {
        HILOGW("isTrackingEnabledDevice is false, not report, tokenId: %{public}s.",
            GetAnonymUint32(tokenId).c_str());
    }
}

void MechBodyControllerService::JudgeAppEnableSwitchAndReportFocustrackingStartEvent(uint32_t tokenId)
{
    bool isEnabledApp = false;
    McControllerManager::GetInstance().GetTrackingEnabled(tokenId, isEnabledApp);
    if (isEnabledApp) {
        std::string processName = MechBodyControllerService::GetAppNameByTokenId(tokenId);
        HisyseventUtils::DotReportFocustrackingStartEvent(processName);
    } else {
        HILOGW("isTrackingEnabledApp is false, not report, tokenId: %{public}s.",
            GetAnonymUint32(tokenId).c_str());
    }
}

int32_t MechBodyControllerService::SetTrackingEnabled(bool &isEnabled, bool isCapsuleSet)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();

    HILOGI("start, tokenId: %{public}s; isEnabled: %{public}s; isCapsuleSet: %{public}s",
        GetAnonymUint32(tokenId).c_str(),
        isEnabled ? "true" : "false", isCapsuleSet ? "true" : "false");

    int32_t ret = Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, PERMISSION_NAME);
    if (ret == Security::AccessToken::PermissionState::PERMISSION_GRANTED || isCapsuleSet) {
        HILOGI("Has permission.");
        {
            std::lock_guard<std::mutex> lock(motionManagersMutex);
            if (motionManagers_.empty()) {
                return DEVICE_NOT_CONNECTED;
            }
            if (isEnabled) {
                McCameraTrackingController::GetInstance().RefreshAutoCenterTimer();
            }
            for (auto it : motionManagers_) {
                std::shared_ptr<MotionManager> motionManager = it.second;
                if (motionManager == nullptr) {
                    continue;
                }
                HILOGI("Set main switch.");
                // set device enable flag
                motionManager->SetMechCameraTrackingEnabled(isEnabled);
            }
        }
        if (isEnabled) {
            JudgeAppEnableSwitchAndReportFocustrackingStartEvent(tokenId);
        }
        return ERR_OK;
    }
    int32_t setResult = McControllerManager::GetInstance().SetTrackingEnabled(tokenId, isEnabled);
    HILOGI("end. Set Tracking Enabled result: %{public}d.", setResult);
    if (isEnabled) {
        JudgeDeviceEnableSwitchAndReportFocustrackingStartEvent(tokenId);
    }
    return setResult;
}

int32_t MechBodyControllerService::GetTrackingEnabledDevice(bool &isEnabled)
{
    bool deviceIsEnable = false;
    {
        std::lock_guard<std::mutex> lock(motionManagersMutex);
        for (auto it : motionManagers_) {
            int32_t mechId = it.first;
            std::shared_ptr motionManager = it.second;
            if (motionManager == nullptr) {
                continue;
            }
            bool isEnabledTmp;
            motionManager->GetMechCameraTrackingEnabled(isEnabledTmp);
            HILOGI("got device tracking state, mech id: %{public}d; isEnable: %{public}s",
                   mechId, isEnabledTmp ? "true" : "false");
            deviceIsEnable |= isEnabledTmp;
        }
    }
    isEnabled = deviceIsEnable;
    return ERR_OK;
}

int32_t MechBodyControllerService::NotifyMechEvent(const int32_t &mechId, const MechEventType &mechEventType)
{
    HILOGI("start, mechEvent: %{public}d", static_cast<int32_t>(mechEventType));
    std::lock_guard<std::mutex> lock(subscribeChannelMutex_);
    for (const auto& it : subscribeChannels_) {
        auto [tokenId, event] = it.first;
        HILOGI("callback, tokenId: %{public}s; event: %{public}d;",
            GetAnonymUint32(tokenId).c_str(), static_cast<int32_t>(event));
        if (mechEventType == event) {
            sptr<IRemoteObject> remote = it.second;
            MessageParcel data;
            if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
                HILOGE("Write interface token failed");
                return SEND_CALLBACK_INFO_FAILED;
            }

            if (!data.WriteInt32(static_cast<int32_t>(mechId))) {
                HILOGE("Write result failed");
                return SEND_CALLBACK_INFO_FAILED;
            }

            if (!data.WriteInt32(static_cast<int32_t>(event))) {
                HILOGE("Write result failed");
                return SEND_CALLBACK_INFO_FAILED;
            }
            MessageParcel reply;
            MessageOption option;
            {
                if (remote == nullptr) {
                    HILOGE("command channel is nullptr for tokenId: %{public}s", GetAnonymUint32(tokenId).c_str());
                } else {
                    int32_t error =
                        remote->SendRequest(static_cast<uint32_t>(IMechBodyControllerCode::SUBSCRIBE_CALLBACK),
                        data, reply, option);
                    HILOGI("Send callback data %{public}s", error == ERR_NONE ? "success" : "failed");
                }
            }
        }
    }
    return ERR_OK;
}

int32_t MechBodyControllerService::GetTrackingEnabled(bool &isEnabled)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    bool deviceIsEnable = false;
    {
        std::lock_guard<std::mutex> lock(motionManagersMutex);
        for (auto it : motionManagers_) {
            int32_t mechId = it.first;
            std::shared_ptr motionManager = it.second;
            if (motionManager == nullptr) {
                continue;
            }
            bool isEnabledTmp;
            motionManager->GetMechCameraTrackingEnabled(isEnabledTmp);
            HILOGI("got device tracking state, mech id: %{public}d; isEnable: %{public}s",
                   mechId, isEnabledTmp ? "true" : "false");
            deviceIsEnable |= isEnabledTmp;
        }
    }
    int32_t ret = Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, PERMISSION_NAME);
    if (ret == Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        HILOGI("Has permission.");
        isEnabled = deviceIsEnable;
        return ERR_OK;
    }
    bool appIsEnable = false;
    int32_t getResult = McControllerManager::GetInstance().GetTrackingEnabled(tokenId, appIsEnable);
    HILOGI("end. Get Tracking Enabled result: %{public}d. app setting enable: %{public}s",
        getResult, appIsEnable ? "true" : "false");
    isEnabled = deviceIsEnable && appIsEnable;
    return getResult;
}

int32_t MechBodyControllerService::RegisterTrackingEventCallback(sptr <IRemoteObject> callback)
{
    // LCOV_EXCL_START
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    if (callback == nullptr) {
        HILOGE("callback is nullptr");
        return INVALID_REMOTE_OBJECT;
    }
    int32_t registerResult = McControllerManager::GetInstance().RegisterTrackingEventCallback(tokenId,
                                                                                              callback);
    HILOGI("end. Register tracking event callback result: %{public}d.", registerResult);
    return registerResult;
    // LCOV_EXCL_STOP
}

int32_t MechBodyControllerService::UnRegisterTrackingEventCallback()
{
    // LCOV_EXCL_START
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    int32_t unregisterResult = McControllerManager::GetInstance().UnRegisterTrackingEventCallback(tokenId);
    HILOGI("end. Unregister tracking event callback result: %{public}d.", unregisterResult);
    return unregisterResult;
    // LCOV_EXCL_STOP
}

int32_t MechBodyControllerService::SetTrackingLayout(CameraTrackingLayout &cameraTrackingLayout)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s; CameraTrackingLayout: %{public}d;", GetAnonymUint32(tokenId).c_str(),
        static_cast<int32_t>(cameraTrackingLayout));
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    int32_t setTrackingLayoutResult = McControllerManager::GetInstance()
        .SetTrackingLayout(tokenId, cameraTrackingLayout);
    HILOGI("end. Set tracking layout result: %{public}d.", setTrackingLayoutResult);
    return setTrackingLayoutResult;
}

int32_t MechBodyControllerService::GetTrackingLayout(CameraTrackingLayout &cameraTrackingLayout)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    int32_t getTrackingLayoutResult =
        McControllerManager::GetInstance().GetTrackingLayout(tokenId, cameraTrackingLayout);
    HILOGI("end. Get tracking layout result: %{public}d.", getTrackingLayoutResult);
    return getTrackingLayoutResult;
}

int32_t MechBodyControllerService::RegisterCmdChannel(const sptr<IRemoteObject> callback)
{
    // LCOV_EXCL_START
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    CHECK_POINTER_RETURN_VALUE(callback, INVALID_PARAMETERS_ERR, "callback");
    {
        std::lock_guard<std::mutex> lock(cmdChannelMutex_);
        sptr <MechControllerIpcDeathListener> diedListener = new MechControllerIpcDeathListener();
        diedListener->tokenId_ = tokenId;
        diedListener->objectType_ = RemoteObjectType::COMMAND_CHANNEL;
        callback->AddDeathRecipient(diedListener);
        cmdChannels_[tokenId] = callback;
    }
    HILOGI("command channel add success, tokenid: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
    // LCOV_EXCL_STOP
}

int32_t MechBodyControllerService::RotateByDegree(const int32_t &mechId, std::string &cmdId,
    const std::shared_ptr<RotateByDegreeParam> &rotateByDegreeParam)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    if (!rotateByDegreeParam) {
        HILOGE("Invalid rotateByDegreeParam");
        return INVALID_ROTATE_PARAM;
    }
    if (rotateByDegreeParam->duration < 0) {
        HILOGE("Invalid duration");
        return INVALID_ROTATE_PARAM;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; rotate param: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, rotateByDegreeParam->ToString().c_str());
    if (rotateByDegreeParam->duration == 0) {
        NotifyOperationResult(tokenId, cmdId, ExecResult::COMPLETED);
        return ERR_OK;
    }
    std::shared_ptr<RotateParam> rotateParam = std::make_shared<RotateParam>();
    rotateParam->degree.yaw = rotateByDegreeParam->degree.yaw;
    rotateParam->degree.roll = rotateByDegreeParam->degree.roll;
    rotateParam->degree.pitch = rotateByDegreeParam->degree.pitch;
    rotateParam->duration = rotateByDegreeParam->duration;
    rotateParam->isRelative = true;
    HILOGI("RotateParam: %{public}s", rotateParam->ToString().c_str());

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->Rotate(rotateParam, tokenId, cmdId);
    HILOGI("end. Rotate By Degree execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::NotifyOperationResult(const uint32_t &tokenId, const std::string &cmdId,
    const ExecResult &result)
{
    HILOGI("start, result: %{public}d;", result);
    McCameraTrackingController::GetInstance().SearchTargetRotateFinish(cmdId);

    MessageParcel data;
    if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
        HILOGE("Write interface token failed");
        return SEND_CALLBACK_INFO_FAILED;
    }

    if (!data.WriteString(cmdId)) {
        HILOGE("Write cmdId failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    if (!data.WriteInt32(static_cast<int32_t>(result))) {
        HILOGE("Write result failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    sptr<IRemoteObject> callback;
    {
        std::lock_guard<std::mutex> lock(cmdChannelMutex_);
        auto it = cmdChannels_.find(tokenId);
        if (it != cmdChannels_.end()) {
            callback = it->second;
        }
    }
    if (callback == nullptr) {
        HILOGI("command channel is nullptr for tokenId: %{public}s", GetAnonymUint32(tokenId).c_str());
        return NAPI_SEND_DATA_FAIL;
    }
    int32_t error =
        callback->SendRequest(static_cast<uint32_t>(IMechBodyControllerCode::ROTATE_CALLBACK),
        data, reply, option);
    HILOGI("Send callback data %{public}s", error == ERR_NONE ? "success" : "failed");

    return ERR_OK;
}

int32_t MechBodyControllerService::NotifyConnectResult(const uint32_t &tokenId, const std::string &cmdId,
    const AttachmentState &state, const MechInfo &mechInfo)
{
    HILOGI("start, state: %{public}d;", static_cast<int32_t>(state));
    MessageParcel data;
    if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
        HILOGE("Write interface token failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    if (!data.WriteString(cmdId)) {
        HILOGE("Write cmdId failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    if (!data.WriteInt32(static_cast<int32_t>(state))) {
        HILOGE("Write state failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    if (!data.WriteParcelable(&mechInfo)) {
        HILOGE("Write mechInfo failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    sptr<IRemoteObject> callback;
    {
        std::lock_guard<std::mutex> lock(cmdChannelMutex_);
        auto it = cmdChannels_.find(tokenId);
        if (it != cmdChannels_.end()) {
            callback = it->second;
        }
    }
    if (callback == nullptr) {
        HILOGI("command channel is nullptr for tokenId: %{public}s", GetAnonymUint32(tokenId).c_str());
        return NAPI_SEND_DATA_FAIL;
    }
    int32_t error =
        callback->SendRequest(static_cast<uint32_t>(IMechBodyControllerCode::CONNECT_DEVICE),
        data, reply, option);
    HILOGI("Send connect callback data %{public}s", error == ERR_NONE ? "success" : "failed");
    return ERR_OK;
}

int32_t MechBodyControllerService::RotateToEulerAngles(const int32_t &mechId, std::string &cmdId,
    const std::shared_ptr<RotateToEulerAnglesParam> &rotateToEulerAnglesParam)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    if (!rotateToEulerAnglesParam) {
        HILOGE("Invalid rotateToEulerAnglesParam");
        return INVALID_ROTATE_PARAM;
    }
    if (rotateToEulerAnglesParam->duration < 0) {
        HILOGE("Invalid duration");
        return INVALID_ROTATE_PARAM;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; rotate param: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, rotateToEulerAnglesParam->ToString().c_str());
    if (rotateToEulerAnglesParam->duration == 0) {
        NotifyOperationResult(tokenId, cmdId, ExecResult::COMPLETED);
        return ERR_OK;
    }
    std::shared_ptr<RotateParam> rotateParam = std::make_shared<RotateParam>();
    rotateParam->degree.yaw = rotateToEulerAnglesParam->angles.yaw;
    rotateParam->degree.roll = rotateToEulerAnglesParam->angles.roll;
    rotateParam->degree.pitch = rotateToEulerAnglesParam->angles.pitch;
    rotateParam->duration = rotateToEulerAnglesParam->duration;
    rotateParam->isRelative = false;
    HILOGI("RotateParam: %{public}s", rotateParam->ToString().c_str());

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->Rotate(rotateParam, tokenId, cmdId);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::GetMaxRotationTime(const int32_t &mechId,
    std::shared_ptr<TimeLimit> &timeLimit)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;",  GetAnonymUint32(tokenId).c_str(), mechId);

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->GetSpeedControlTimeLimit(timeLimit);
    HILOGI("end. result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::GetMaxRotationSpeed(const int32_t &mechId,
    RotateSpeedLimit &speedLimit)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;",  GetAnonymUint32(tokenId).c_str(), mechId);

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->GetRotateSpeedLimit(speedLimit);
    HILOGI("end. result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::RotateBySpeed(const int32_t &mechId, std::string &cmdId,
    const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    if (rotateBySpeedParam == nullptr) {
        HILOGE("rotateBySpeedParam is nullptr.");
        return INVALID_ROTATE_PARAM;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; rotate speed param: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, rotateBySpeedParam->ToString().c_str());

    if (rotateBySpeedParam->duration == 0) {
        NotifyOperationResult(tokenId, cmdId, ExecResult::COMPLETED);
        return ERR_OK;
    }
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->RotateBySpeed(rotateBySpeedParam, tokenId, cmdId);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::StopMoving(const int32_t &mechId, std::string &cmdId)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; cmdId: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, cmdId.c_str());
    McControllerManager::GetInstance().SearchTargetStop();
    int32_t result = ERR_OK;
    {
        std::lock_guard<std::mutex> lock(motionManagersMutex);
        if (motionManagers_.empty()) {
            return DEVICE_NOT_CONNECTED;
        }
        auto it = motionManagers_.find(mechId);
        if (it == motionManagers_.end()) {
            return DEVICE_NOT_CONNECTED;
        }
        std::shared_ptr<MotionManager> motionManager = it->second;
        if (motionManager == nullptr) {
            HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
                   GetAnonymUint32(tokenId).c_str(), mechId);
            return DEVICE_NOT_CONNECTED;
        }
        result = motionManager->StopRotate(tokenId, cmdId);
    }
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::GetRotationAngles(const int32_t &mechId,
    std::shared_ptr<EulerAngles> &eulerAngles)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;", GetAnonymUint32(tokenId).c_str(), mechId);
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->GetCurrentPosition(eulerAngles);
    HILOGI("end. query result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::GetRotationDegreeLimits(const int32_t &mechId,
    RotateDegreeLimit &rotationLimit)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;", GetAnonymUint32(tokenId).c_str(), mechId);
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->GetRotationLimit(rotationLimit);
    HILOGI("end. query result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::GetRotationAxesStatus(const int32_t &mechId,
    RotationAxesStatus &axesStatus)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;", GetAnonymUint32(tokenId).c_str(), mechId);
    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->GetRotationAxesStatus(mechId, axesStatus);
    HILOGI("end. query result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::RegisterRotationAxesStatusChangeCallback(const sptr <IRemoteObject> callback)
{
    // LCOV_EXCL_START
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (callback == nullptr) {
        HILOGE("callback is nullptr");
        return INVALID_REMOTE_OBJECT;
    }

    sptr <MechControllerIpcDeathListener> diedListener = new MechControllerIpcDeathListener();
    diedListener->tokenId_ = tokenId;
    diedListener->objectType_ = RemoteObjectType::ROTATION_AXES_STATUS_CALLBACK;
    callback->AddDeathRecipient(diedListener);
    {
        std::lock_guard<std::mutex> lock(AxesStatusChangeCallbackMutex_);
        rotationAxesStatusChangeCallback_[tokenId] = callback;
    }
    HILOGI("end, callback add success, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
    // LCOV_EXCL_STOP
}

int32_t MechBodyControllerService::UnRegisterRotationAxesStatusChangeCallback()
{
    // LCOV_EXCL_START
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    std::lock_guard<std::mutex> lock(AxesStatusChangeCallbackMutex_);
    rotationAxesStatusChangeCallback_.erase(tokenId);
    HILOGI("end, callback remove success, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
    // LCOV_EXCL_STOP
}

int32_t MechBodyControllerService::OnRotationAxesStatusChange(const int32_t &mechId,
                                                              const RotationAxesStatus &axesStatus)
{
    HILOGI("start notify Rotation Axes Status Change, mechId: %{public}d; axesStatus: %{public}s", mechId,
           axesStatus.ToString().c_str());
    std::map<uint32_t, sptr<IRemoteObject>> callbacksCopy;
    {
        std::lock_guard<std::mutex> lock(AxesStatusChangeCallbackMutex_);
        callbacksCopy = rotationAxesStatusChangeCallback_;
    }
    for (const auto &item: callbacksCopy) {
        int32_t tokenId = item.first;
        HILOGI("notify Rotation Axes Status to tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
        sptr <IRemoteObject> callback = item.second;
        if (callback == nullptr) {
            HILOGE("callback is null");
            continue;
        }
        MessageParcel data;
        if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
            HILOGE("Write interface token failed");
            continue;
        }

        if (!data.WriteInt32(mechId)) {
            HILOGE("Write mechId failed.");
            continue;
        }

        if (!data.WriteParcelable(&axesStatus)) {
            HILOGE("Write axesStatus failed");
            continue;
        }
        MessageParcel reply;
        MessageOption option;
        int32_t error =
            callback->SendRequest(static_cast<uint32_t>(IMechBodyControllerCode::ROTATION_AXES_STATUS_CHANGE_CALLBACK),
            data, reply, option);
        HILOGI("notify tracking event to tokenId: %{public}s; axesStatus: %{public}s", GetAnonymUint32(tokenId).c_str(),
            error == ERR_NONE ? "success" : "failed");
    }
    return ERR_OK;
}

int32_t MechBodyControllerService::SearchTarget(std::string &napiCmdId,
    const std::shared_ptr<TargetInfo> &targetInfo, const std::shared_ptr<SearchParams> &searchParams)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (targetInfo == nullptr || searchParams == nullptr) {
        HILOGE("search param is nullptr");
        return INVALID_PARAMETERS_ERR;
    }
    HILOGI("start, tokenId: %{public}s; cmdId: %{public}s; targetInfo: %{public}s; searchParams: %{public}s",
        GetAnonymUint32(tokenId).c_str(), napiCmdId.c_str(),
        targetInfo->ToString().c_str(), searchParams->ToString().c_str());
    int32_t result = McControllerManager::GetInstance().SearchTarget(napiCmdId, tokenId, targetInfo, searchParams);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::SearchTargetEnd(const uint32_t &tokenId,
    const std::string &napiCmdId, const int32_t &targetNum)
{
    HILOGI("start, cmdId: %{public}s; targetNum: %{public}d", napiCmdId.c_str(), targetNum);
    MessageParcel data;
    if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
        HILOGE("Write interface token failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    if (!data.WriteString(napiCmdId)) {
        HILOGE("Write cmdId failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    if (!data.WriteInt32(targetNum)) {
        HILOGE("Write targetNum failed");
        return SEND_CALLBACK_INFO_FAILED;
    }
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    std::map<uint32_t, sptr<IRemoteObject>> snapshot;
    {
        std::lock_guard<std::mutex> lock(cmdChannelMutex_);
        snapshot = cmdChannels_;
    }
    for (const auto &item : snapshot) {
        uint32_t tokenId = item.first;
        HILOGI("start send callback data to tokenId: %{public}s; ", GetAnonymUint32(tokenId).c_str());
        sptr<IRemoteObject> callback = item.second;
        if (callback == nullptr) {
            HILOGI("command channel is nullptr for tokenId: %{public}s", GetAnonymUint32(tokenId).c_str());
            continue;
        }
        int32_t error = callback->SendRequest(
            static_cast<uint32_t>(IMechBodyControllerCode::SEARCH_TARGET_CALLBACK), data, reply, option);
        HILOGI("Send callback data %{public}s", error == ERR_NONE ? "success" : "failed");
    }
    return ERR_OK;
}

bool MechBodyControllerService::IsSystemApp()
{
    uint64_t accessTokenIDEx = IPCSkeleton::GetCallingFullTokenID();
    return OHOS::Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(accessTokenIDEx);
}

int32_t MechBodyControllerService::Move(const int32_t &mechId, std::string &cmdId,
    const std::shared_ptr<MoveParams> &moveParams)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    if (moveParams == nullptr) {
        HILOGE("moveParams is nullptr.");
        return INVALID_ROTATE_PARAM;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; moveParams: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, moveParams->ToString().c_str());

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->Move(tokenId, cmdId, moveParams);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::MoveBySpeed(const int32_t &mechId, std::string &cmdId, uint16_t duration,
    const std::shared_ptr<SpeedParams > &speedParams)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    if (duration < 0) {
        HILOGE("Invalid duration");
        return INVALID_ROTATE_PARAM;
    }
    if (speedParams == nullptr) {
        HILOGE("moveParams is nullptr.");
        return INVALID_ROTATE_PARAM;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; duration: %{public}d moveParams: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, duration, speedParams->ToString().c_str());

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->MoveBySpeed(tokenId, cmdId, duration, speedParams);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::TurnBySpeed(const int32_t &mechId, std::string &cmdId,
    float angleSpeed, uint16_t duration)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    if (duration < 0) {
        HILOGE("Invalid duration");
        return INVALID_ROTATE_PARAM;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; duration: %{public}d, angleSpeed: %{public}s",
        GetAnonymUint32(tokenId).c_str(), mechId, duration, std::to_string(angleSpeed).c_str());

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->TurnBySpeed(tokenId, cmdId, angleSpeed, duration);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::IsSupportAction(const int32_t &mechId, ActionType actionType, bool &isSupport)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d, actionType: %{public}d",
        GetAnonymUint32(tokenId).c_str(), mechId, static_cast<int32_t>(actionType));

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->IsSupportAction(tokenId, actionType, isSupport);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::DoAction(const int32_t &mechId, std::string &cmdId,
    ActionType actionType)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }

    HILOGI("start, tokenId: %{public}s; mechId: %{public}d; actionType: %{public}d",
        GetAnonymUint32(tokenId).c_str(), mechId, static_cast<uint32_t>(actionType));

    std::lock_guard<std::mutex> lock(motionManagersMutex);
    if (motionManagers_.empty()) {
        return DEVICE_NOT_CONNECTED;
    }
    auto it = motionManagers_.find(mechId);
    if (it == motionManagers_.end()) {
        return DEVICE_NOT_CONNECTED;
    }
    std::shared_ptr<MotionManager> motionManager = it->second;
    if (motionManager == nullptr) {
        HILOGE("motionManager not exist. tokenId: %{public}s; mechId: %{public}d",
            GetAnonymUint32(tokenId).c_str(), mechId);
        return DEVICE_NOT_CONNECTED;
    }
    int32_t result = motionManager->DoAction(tokenId, cmdId, actionType);
    HILOGI("end. execute result: %{public}d.", result);
    return result;
}

int32_t MechBodyControllerService::SubscribeCallback(sptr <IRemoteObject> &callback, MechEventType mechEventType)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (callback == nullptr) {
        HILOGE("callback is nullptr");
        return INVALID_REMOTE_OBJECT;
    }
    HILOGI("start, tokenId: %{public}s; mechEventType: %{public}d;",
        GetAnonymUint32(tokenId).c_str(), static_cast<int32_t>(mechEventType));

    sptr <MechControllerIpcDeathListener> diedListener = new MechControllerIpcDeathListener();
    diedListener->tokenId_ = tokenId;
    diedListener->objectType_ = RemoteObjectType::SUBSCRIBE_CALLBACK;
    diedListener->mechEventType_ = mechEventType;
    CHECK_POINTER_RETURN_VALUE(callback, INVALID_PARAMETERS_ERR, "callback");
    callback->AddDeathRecipient(diedListener);
    {
        std::lock_guard<std::mutex> lock(subscribeChannelMutex_);
        subscribeChannels_[std::pair(tokenId, mechEventType)] = callback;
        HILOGI(
            "end, callback add success, tokenId: %{public}s; mechEventType: %{public}d;"
            "subscribeChannels_ size: %{public}zu;",
            GetAnonymUint32(tokenId).c_str(), static_cast<int32_t>(mechEventType), subscribeChannels_.size());
    }
    std::set<MechInfo> mechInfos;
    if ((mechEventType == MechEventType::DEVICE_ADSORBED || mechEventType == MechEventType::DEVICE_UNADSORBED) &&
        MechConnectManager::GetInstance().GetConnectMechList(mechInfos)) {
        for (const auto& mechInfo : mechInfos) {
            if ((mechInfo.state == AttachmentState::ATTACHED && mechEventType == MechEventType::DEVICE_ADSORBED) ||
                (mechInfo.state == AttachmentState::DETACHED && mechEventType == MechEventType::DEVICE_UNADSORBED)) {
                NotifyMechEvent(mechInfo.mechId, mechEventType);
            }
        }
    }
    return ERR_OK;
}

int32_t MechBodyControllerService::UnSubscribeCallback(MechEventType mechEventType)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s; mechEventType: %{public}d;",
        GetAnonymUint32(tokenId).c_str(), static_cast<int32_t>(mechEventType));
    std::lock_guard<std::mutex> lock(subscribeChannelMutex_);
    subscribeChannels_.erase(std::pair(tokenId, mechEventType));
    return ERR_OK;
}

int32_t MechBodyControllerService::ConnectDevice(std::string &cmdId,
    const std::shared_ptr<AddressInfo> &addrInfo,
    const std::shared_ptr<ConnectParam> &params)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s; address: %{public}s; addressType: %{public}d;",
        GetAnonymUint32(tokenId).c_str(), GetAnonymStr(addrInfo->address).c_str(),
        static_cast<int32_t>(addrInfo->addressType));
    int32_t ret = Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, PERMISSION_NAME);
    if (ret != Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        HILOGE("%{public}s: PERMISSION_DENIED", PERMISSION_NAME.c_str());
        return PERMISSION_DENIED;
    }
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (addrInfo->address.empty()) {
        HILOGE("address is empty.");
        return INVALID_PARAMETERS_ERR;
    }
    g_connectStartTime = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()).time_since_epoch().count());

    {
        std::lock_guard<std::mutex> lock(connectRequestMutex_);
        connectRequests_[addrInfo->address] = std::make_pair(tokenId, cmdId);
    }

    int32_t connectResult = BleSendManager::GetInstance().MechbodyConnect(addrInfo->address, params->deviceName,
        params->identifier);
    if (connectResult != ERR_OK) {
        HILOGE("MechbodyConnect failed, rollback connect request, address: %{public}s, result: %{public}d",
            GetAnonymStr(addrInfo->address).c_str(), connectResult);
        std::lock_guard<std::mutex> lock(connectRequestMutex_);
        // 条目可能已被同地址的并发请求覆写，仅当记录仍属于本请求时才回滚，避免误删后到请求方
        auto reqIt = connectRequests_.find(addrInfo->address);
        if (reqIt != connectRequests_.end() && reqIt->second == std::make_pair(tokenId, cmdId)) {
            connectRequests_.erase(reqIt);
        }
        return connectResult;
    }

    HILOGI("end");
    return ERR_OK;
}

int32_t MechBodyControllerService::DisconnectDevice(std::string &cmdId, int32_t mechId)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;",
        GetAnonymUint32(tokenId).c_str(), mechId);
    int32_t ret = Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, PERMISSION_NAME);
    if (ret != Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        HILOGE("%{public}s: PERMISSION_DENIED", PERMISSION_NAME.c_str());
        return PERMISSION_DENIED;
    }
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    MechInfo mechInfo;
    if (!MechConnectManager::GetInstance().GetMechBasicInfo(mechId, mechInfo)) {
        HILOGE("device not found, mechId: %{public}d", mechId);
        return DEVICE_NOT_CONNECTED;
    }

    {
        std::lock_guard<std::mutex> lock(disconnectRequestMutex_);
        disconnectRequests_[mechId] = std::make_pair(tokenId, cmdId);
    }

    BleSendManager::GetInstance().MechbodyDisConnect(mechInfo);

    HILOGI("end");
    return ERR_OK;
}

int32_t MechBodyControllerService::GetDeviceAdsorbState(const int32_t &mechId, AttachmentState &state)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    if (mechId < 0) {
        HILOGE("Invalid mech id");
        return INVALID_MECH_ID;
    }
    HILOGI("start, tokenId: %{public}s; mechId: %{public}d;", GetAnonymUint32(tokenId).c_str(), mechId);
    MechInfo mechInfo;
    if (!MechConnectManager::GetInstance().GetMechBasicInfo(mechId, mechInfo)) {
        HILOGE("device not found, mechId: %{public}d", mechId);
        state = AttachmentState::UNKNOWN;
        return DEVICE_NOT_CONNECTED;
    }
    state = mechInfo.state;
    HILOGI("end, state: %{public}d", static_cast<int32_t>(state));
    return ERR_OK;
}

int32_t MechBodyControllerService::RegisterBatteryLevelCallback(sptr<IRemoteObject> callback, int32_t mechId)
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s, mechId: %{public}d", GetAnonymUint32(tokenId).c_str(), mechId);
    if (callback == nullptr) {
        HILOGE("callback is nullptr");
        return INVALID_REMOTE_OBJECT;
    }
    if (!IsSystemApp()) {
        HILOGE("current app is not system app.");
        return PERMISSION_DENIED;
    }
    auto *batteryManager = BleSendManager::GetInstance().GetBatteryManager();
    MechInfo targetMechInfo;
    if (!MechConnectManager::GetInstance().GetMechBasicInfo(mechId, targetMechInfo)) {
        HILOGE("mechId: %{public}d not connected", mechId);
        return DEVICE_NOT_CONNECTED;
    }
    if (batteryManager == nullptr || !batteryManager->IsObserverRegistered()) {
        HILOGE("mechId: %{public}d does not support battery service", mechId);
        return DEVICE_NOT_SUPPORTED;
    }
    bool needRequestBattery = false;
    {
        std::lock_guard<std::mutex> lock(batteryLevelCallbackMutex_);
        sptr<MechControllerIpcDeathListener> diedListener = new MechControllerIpcDeathListener();
        diedListener->tokenId_ = tokenId;
        diedListener->objectType_ = RemoteObjectType::BATTERY_LEVEL_CALLBACK;
        callback->AddDeathRecipient(diedListener);
        batteryLevelCallback_[tokenId] = callback;
        int32_t cachedLevel = batteryManager->GetCachedBatteryLevel();
        if (cachedLevel != BATTERY_LEVEL_NOT_QUERIED) {
            bool isCharging = batteryManager->GetIsCharging();
            NotifyBatteryLevelChangeToToken(tokenId, callback, mechId, cachedLevel, isCharging);
        } else {
            needRequestBattery = true;
        }
    }
    if (needRequestBattery) {
        batteryManager->RequestBatteryLevel();
    }
    return ERR_OK;
}

int32_t MechBodyControllerService::UnRegisterBatteryLevelCallback()
{
    uint32_t tokenId = IPCSkeleton::GetCallingTokenID();
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    {
        std::lock_guard<std::mutex> lock(batteryLevelCallbackMutex_);
        batteryLevelCallback_.erase(tokenId);
    }
    return ERR_OK;
}

void MechBodyControllerService::NotifyBatteryLevelChangeToToken(uint32_t tokenId,
    const sptr<IRemoteObject> &callback, int32_t mechId, int32_t batteryLevel, bool isCharging)
{
    if (callback == nullptr) {
        HILOGE("battery callback is nullptr for tokenId: %{public}s", GetAnonymUint32(tokenId).c_str());
        return;
    }
    MessageParcel data;
    if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN)) {
        HILOGE("Write interface token failed");
        return;
    }
    if (!data.WriteInt32(mechId)) {
        HILOGE("Write mechId failed");
        return;
    }
    if (!data.WriteInt32(batteryLevel)) {
        HILOGE("Write batteryLevel failed");
        return;
    }
    if (!data.WriteBool(isCharging)) {
        HILOGE("Write isCharging failed");
        return;
    }
    MessageParcel reply;
    MessageOption option;
    int32_t error = callback->SendRequest(
        static_cast<uint32_t>(IMechBodyControllerCode::BATTERY_LEVEL_CHANGE_CALLBACK), data, reply, option);
    HILOGI("Send battery callback %{public}s, tokenId: %{public}s",
        error == ERR_NONE ? "success" : "failed", GetAnonymUint32(tokenId).c_str());
}

int32_t MechBodyControllerService::NotifyBatteryLevelChange(int32_t mechId, int32_t batteryLevel, bool isCharging)
{
    HILOGI("mechId: %{public}d, batteryLevel: %{public}d, isCharging: %{public}d",
        mechId, batteryLevel, isCharging);
    std::lock_guard<std::mutex> lock(batteryLevelCallbackMutex_);
    for (const auto &it : batteryLevelCallback_) {
        NotifyBatteryLevelChangeToToken(it.first, it.second, mechId, batteryLevel, isCharging);
    }
    return ERR_OK;
}
} // namespace MechBodyController
} // namespace OHOS
