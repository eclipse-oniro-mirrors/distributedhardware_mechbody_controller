/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License"),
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

#include "mechbody_controller_log.h"
#include "js_mech_manager_service.h"

namespace OHOS {
namespace MechBodyController {
namespace {
    const std::string TAG = "JsMechManagerService";
}

JsMechManagerService& JsMechManagerService::GetInstance()
{
    static auto instance = new JsMechManagerService();
    return *instance;
}

JsMechManagerService::JsMechManagerService()
{
}

JsMechManagerService::~JsMechManagerService()
{
    HILOGI("~JsMechManagerService.");
}

bool JsMechManagerService::IsCallbackAlive(std::mutex &mutex, std::set<CallbackFunctionInfo> &callbacks,
    const CallbackFunctionInfo &item)
{
    std::lock_guard<std::mutex> lock(mutex);
    for (const auto &entry : callbacks) {
        if (entry.callbackRef == item.callbackRef) {
            return true;
        }
    }
    return false;
}

bool JsMechManagerService::IsCallbackAlive(std::mutex &mutex,
    std::map<int32_t, std::set<CallbackFunctionInfo>> &callbacks, int32_t mechId,
    const CallbackFunctionInfo &item)
{
    std::lock_guard<std::mutex> lock(mutex);
    auto it = callbacks.find(mechId);
    if (it == callbacks.end()) {
        return false;
    }
    for (const auto &entry : it->second) {
        if (entry.callbackRef == item.callbackRef) {
            return true;
        }
    }
    return false;
}

napi_value JsMechManagerService::CreateAttachStateEvent(napi_env env,
    const AttachmentState &attachmentState, const std::shared_ptr<MechInfo> &mechInfo)
{
    napi_value jsEvent;
    napi_create_object(env, &jsEvent);

    napi_value jsState;
    napi_create_int32(env, static_cast<int32_t>(attachmentState), &jsState);
    napi_set_named_property(env, jsEvent, "state", jsState);

    napi_value jsMechInfo;
    napi_create_object(env, &jsMechInfo);

    napi_value jsMechId;
    napi_create_int32(env, mechInfo->mechId, &jsMechId);
    napi_set_named_property(env, jsMechInfo, "mechId", jsMechId);

    napi_value jsMechType;
    napi_create_int32(env, static_cast<int32_t>(mechInfo->mechType), &jsMechType);
    napi_set_named_property(env, jsMechInfo, "mechDeviceType", jsMechType);

    napi_value jsMechName;
    napi_create_string_utf8(env, mechInfo->mechName.c_str(), NAPI_AUTO_LENGTH, &jsMechName);
    napi_set_named_property(env, jsMechInfo, "mechName", jsMechName);

    napi_set_named_property(env, jsEvent, "mechInfo", jsMechInfo);
    return jsEvent;
}

int32_t JsMechManagerService::AttachStateChangeCallback(const AttachmentState &attachmentState,
    const std::shared_ptr<MechInfo> &mechInfo)
{
    CHECK_POINTER_RETURN_VALUE(mechInfo, INVALID_PARAMETERS_ERR, "mechInfo");
    std::vector<CallbackFunctionInfo> callbacksCopy;
    {
        std::lock_guard<std::mutex> lock(attachStateChangeCallbackMutex_);
        callbacksCopy.assign(attachStateChangeCallback_.begin(), attachStateChangeCallback_.end());
    }
    for (const auto &item: callbacksCopy) {
        auto task = [item, attachmentState, mechInfo]() {
            napi_handle_scope scope;
            napi_status res = napi_open_handle_scope(item.env, &scope);
            if (res != napi_ok || scope == nullptr) {
                HILOGE("open handle scope failed!");
                return;
            }

            napi_value jsEvent = CreateAttachStateEvent(item.env, attachmentState, mechInfo);

            if (!IsCallbackAlive(GetInstance().attachStateChangeCallbackMutex_,
                GetInstance().attachStateChangeCallback_, item)) {
                HILOGI("attachStateChange callback unregistered, skip");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value callback = nullptr;
            napi_status getRefStatus = napi_get_reference_value(item.env, item.callbackRef, &callback);
            if (getRefStatus != napi_ok || callback == nullptr) {
                HILOGE("get callback reference failed!");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value global;
            napi_get_global(item.env, &global);

            napi_value result;
            napi_call_function(item.env, global, callback, 1, &jsEvent, &result);

            napi_close_handle_scope(item.env, scope);
        };
        napi_send_event(item.env, task, napi_eprio_high, "MechbodyTask");
    }
    HILOGI("end");
    return ERR_OK;
}

int32_t JsMechManagerService::TrackingEventCallback(const int32_t &mechId,
    const TrackingEvent &trackingEvent)
{
    HILOGI("start. mechId: %{public}d, TrackingEvent: %{public}d", mechId, static_cast<int32_t>(trackingEvent));
    std::vector<CallbackFunctionInfo> callbacksCopy;
    {
        std::lock_guard<std::mutex> lock(trackingEventCallbackMutex_);
        callbacksCopy.assign(trackingEventCallback.begin(), trackingEventCallback.end());
    }
    for (const auto &item: callbacksCopy) {
        auto task = [item, mechId, trackingEvent]() {
            napi_handle_scope scope;
            napi_status res = napi_open_handle_scope(item.env, &scope);
            if (res != napi_ok || scope == nullptr) {
                HILOGE("open handle scope failed!");
                return;
            }

            napi_value jsEvent;
            napi_create_object(item.env, &jsEvent);

            napi_value jsTrackingEvent;
            napi_create_int32(item.env, static_cast<int32_t>(trackingEvent), &jsTrackingEvent);
            napi_set_named_property(item.env, jsEvent, "event", jsTrackingEvent);

            if (!IsCallbackAlive(GetInstance().trackingEventCallbackMutex_,
                GetInstance().trackingEventCallback, item)) {
                HILOGI("trackingEvent callback unregistered, skip");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value callback = nullptr;
            napi_status getRefStatus = napi_get_reference_value(item.env, item.callbackRef, &callback);
            if (getRefStatus != napi_ok || callback == nullptr) {
                HILOGE("get callback reference failed!");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value global;
            napi_get_global(item.env, &global);

            napi_value result;
            napi_call_function(item.env, global, callback, 1, &jsEvent, &result);

            napi_close_handle_scope(item.env, scope);
        };
        napi_send_event(item.env, task, napi_eprio_high, "MechbodyTask");
    }

    HILOGI("end");
    return ERR_OK;
}

napi_value JsMechManagerService::CreateRotationAxesStatusEvent(napi_env env, int32_t mechId,
    const std::shared_ptr<RotationAxesStatus> &rotationAxesStatus)
{
    napi_value jsEvent;
    napi_create_object(env, &jsEvent);
    napi_value jsMechId;
    napi_create_int32(env, mechId, &jsMechId);
    napi_set_named_property(env, jsEvent, "mechId", jsMechId);

    napi_value jsStatus;
    napi_create_object(env, &jsStatus);
    napi_value jsYawEnabled;
    napi_value jsRollEnabled;
    napi_value jsPitchEnabled;
    napi_value jsYawLimited;
    napi_value jsRollLimited;
    napi_value jsPitchLimited;
    napi_get_boolean(env, rotationAxesStatus->yawEnabled, &jsYawEnabled);
    napi_get_boolean(env, rotationAxesStatus->rollEnabled, &jsRollEnabled);
    napi_get_boolean(env, rotationAxesStatus->pitchEnabled, &jsPitchEnabled);
    napi_create_int32(env, static_cast<int32_t>(rotationAxesStatus->yawLimited), &jsYawLimited);
    napi_create_int32(env, static_cast<int32_t>(rotationAxesStatus->rollLimited), &jsRollLimited);
    napi_create_int32(env, static_cast<int32_t>(rotationAxesStatus->pitchLimited), &jsPitchLimited);
    napi_set_named_property(env, jsStatus, "yawEnabled", jsYawEnabled);
    napi_set_named_property(env, jsStatus, "rollEnabled", jsRollEnabled);
    napi_set_named_property(env, jsStatus, "pitchEnabled", jsPitchEnabled);
    napi_set_named_property(env, jsStatus, "yawLimited", jsYawLimited);
    napi_set_named_property(env, jsStatus, "rollLimited", jsRollLimited);
    napi_set_named_property(env, jsStatus, "pitchLimited", jsPitchLimited);
    napi_set_named_property(env, jsEvent, "status", jsStatus);
    return jsEvent;
}

int32_t JsMechManagerService::RotationAxesStatusChangeCallback(const int32_t &mechId,
    const std::shared_ptr<RotationAxesStatus> &rotationAxesStatus)
{
    CHECK_POINTER_RETURN_VALUE(rotationAxesStatus, INVALID_PARAMETERS_ERR, "rotationAxesStatus");
    std::vector<CallbackFunctionInfo> callbacksCopy;
    {
        std::lock_guard<std::mutex> lock(rotateAxisStatusChangeCallbackMutex_);
        callbacksCopy.assign(rotateAxisStatusChangeCallback.begin(), rotateAxisStatusChangeCallback.end());
    }
    for (const auto &item: callbacksCopy) {
        auto task = [item, mechId, rotationAxesStatus]() {
            napi_handle_scope scope;
            napi_status res = napi_open_handle_scope(item.env, &scope);
            if (res != napi_ok || scope == nullptr) {
                HILOGE("open handle scope failed!");
                return;
            }
            napi_value jsEvent = CreateRotationAxesStatusEvent(item.env, mechId, rotationAxesStatus);

            if (!IsCallbackAlive(GetInstance().rotateAxisStatusChangeCallbackMutex_,
                GetInstance().rotateAxisStatusChangeCallback, item)) {
                HILOGI("rotationAxesStatusChange callback unregistered, skip");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value callback = nullptr;
            napi_status getRefStatus = napi_get_reference_value(item.env, item.callbackRef, &callback);
            if (getRefStatus != napi_ok || callback == nullptr) {
                HILOGE("get callback reference failed!");
                napi_close_handle_scope(item.env, scope);
                return;
            }
            napi_value global;
            napi_get_global(item.env, &global);
            napi_value result;
            napi_call_function(item.env, global, callback, 1, &jsEvent, &result);
            napi_close_handle_scope(item.env, scope);
        };
        napi_send_event(item.env, task, napi_eprio_high, "MechbodyTask");
    }
    HILOGI("end");
    return ERR_OK;
}

int32_t JsMechManagerService::RotatePromiseFulfillment(const std::string &cmdId,
    const int32_t &result)
{
    HILOGI("RotatePrimiseFulfillmentParam cmdId: %{public}s", cmdId.c_str());
    std::shared_ptr<RotatePrimiseFulfillmentParam> param;
    {
        std::lock_guard<std::mutex> lock(JsMechManagerService::GetInstance().promiseParamsMutex_);
        auto it = JsMechManagerService::GetInstance().promiseParams_.find(cmdId);
        if (it == JsMechManagerService::GetInstance().promiseParams_.end()) {
            HILOGE("RotatePrimiseFulfillmentParam not found, cmdId: %{public}s", cmdId.c_str());
            return ERR_OK;
        }
        param = it->second;
        JsMechManagerService::GetInstance().promiseParams_.erase(it);
    }
    auto task = [cmdId, param, result]() {
        napi_handle_scope scope;
        napi_status res = napi_open_handle_scope(param->env, &scope);
        if (res != napi_ok || scope == nullptr) {
            HILOGE("open handle scope failed!");
            return;
        }

        // 创建 JavaScript 返回值
        napi_value jsResult;
        if (param->isReturnVoid) {
            napi_get_undefined(param->env, &jsResult);
        } else {
            napi_create_int32(param->env, result, &jsResult);
        }

        // 解析 Promise
        napi_status status = napi_resolve_deferred(param->env, param->deferred, jsResult);
        if (status != napi_ok) {
            HILOGI("Promise Fulfillment failed for cmdId: %{public}s", cmdId.c_str());
        }
        napi_close_handle_scope(param->env, scope);
    };
    napi_status status = napi_send_event(param->env, task, napi_eprio_high, "MechbodyTask");
    HILOGI("RotatePromise send result: %{public}s", status == napi_ok ? "success" : "failed");
    return ERR_OK;
}

int32_t JsMechManagerService::SearchTargetCallback(std::string &cmdId, const int32_t &targetsNum, const int32_t &result)
{
    HILOGI("cmdId: %{public}s; targetCount: %{public}d", cmdId.c_str(), targetsNum);
    std::shared_ptr<RotatePrimiseFulfillmentParam> param;
    {
        std::lock_guard<std::mutex> lock(searchTargetCallbackMutex_);
        auto it = searchTargetCallback_.find(cmdId);
        if (it == searchTargetCallback_.end()) {
            HILOGE("searchTarget Callback not found, cmdId: %{public}s", cmdId.c_str());
            return ERR_OK;
        }
        param = it->second;
        searchTargetCallback_.erase(it);
    }
    auto task = [cmdId, param, targetsNum]() {
        napi_handle_scope scope;
        napi_status res = napi_open_handle_scope(param->env, &scope);
        if (res != napi_ok || scope == nullptr) {
            HILOGE("open handle scope failed!");
            return;
        }

        napi_value jsEvent;
        napi_create_object(param->env, &jsEvent);

        napi_value targetsNumJs;
        napi_create_int32(param->env, targetsNum, &targetsNumJs);
        napi_set_named_property(param->env, jsEvent, "targetCount", targetsNumJs);

        napi_status status = napi_resolve_deferred(param->env, param->deferred, jsEvent);
        if (status != napi_ok) {
            HILOGI("Promise Fulfillment failed for cmdId: %{public}s", cmdId.c_str());
        }
        napi_close_handle_scope(param->env, scope);
    };
    napi_send_event(param->env, task, napi_eprio_high, "MechbodyTask");

    return ERR_OK;
}

void JsMechManagerService::InvokeCallbackTask(
    const CallbackFunctionInfo &item, int32_t mechId, MechEventType mechEventType)
{
    napi_handle_scope scope;
    napi_status res = napi_open_handle_scope(item.env, &scope);
    if (res != napi_ok || scope == nullptr) {
        HILOGE("open handle scope failed!");
        return;
    }

    napi_value jsMechEvent;
    napi_create_object(item.env, &jsMechEvent);

    // 创建第一个参数：mechId
    napi_value jsMechId;
    napi_create_int32(item.env, mechId, &jsMechId);
    napi_set_named_property(item.env, jsMechEvent, "mechId", jsMechId);

    // 创建第二个参数：mechEventType
    napi_value jsMechEventType;
    napi_create_int32(item.env, static_cast<int32_t>(mechEventType), &jsMechEventType);
    napi_set_named_property(item.env, jsMechEvent, "event", jsMechEventType);

    // // 获得回调方法
    napi_value callback = nullptr;
    napi_status getRefStatus = napi_get_reference_value(item.env, item.callbackRef, &callback);
    if (getRefStatus != napi_ok || callback == nullptr) {
        HILOGE("get callback reference failed!");
        napi_close_handle_scope(item.env, scope);
        return;
    }

    napi_value global;
    napi_get_global(item.env, &global);

    // 执行回调方法，传递一个参数
    napi_call_function(item.env, global, callback, 1, &jsMechEvent, nullptr); // 原代码中 result 未使用，传 nullptr 等效

    napi_close_handle_scope(item.env, scope);
}

int32_t JsMechManagerService::SubscribeCallbackInvoke(const int32_t &mechId, const MechEventType &mechEventType)
{
    HILOGI("start. mechId: %{public}d, mechEventType: %{public}d", mechId, static_cast<int32_t>(mechEventType));

    //此处不能加subscribeCallbackMutex_，会出现死锁。
    auto it = subscribeCallback_.find(mechEventType);
    if (it != subscribeCallback_.end()) {
        std::set<CallbackFunctionInfo> callbackSet = it->second;
        for (const auto &item : callbackSet) {
            auto task = [item, mechId, mechEventType]() {
                InvokeCallbackTask(item, mechId, mechEventType);
            };
            napi_send_event(item.env, task, napi_eprio_high, "MechbodyTask");
        }
    } else {
        HILOGW("No callback found for mechEventType: %{public}d", static_cast<int32_t>(mechEventType));
    }

    HILOGI("end");
    return ERR_OK;
}

int32_t JsMechManagerService::ConnectCallback(const std::string &cmdId, const AttachmentState &state,
    const std::shared_ptr<MechInfo> &mechInfo)
{
    HILOGI("cmdId: %{public}s, state: %{public}d", cmdId.c_str(), static_cast<int32_t>(state));
    CHECK_POINTER_RETURN_VALUE(mechInfo, INVALID_PARAMETERS_ERR, "mechInfo");
    std::lock_guard<std::mutex> lock(connectCallbackMutex_);
    auto it = connectCallback_.find(cmdId);
    if (it == connectCallback_.end()) {
        HILOGE("connect callback not found, cmdId: %{public}s", cmdId.c_str());
        return ERR_OK;
    }
    std::shared_ptr<RotatePrimiseFulfillmentParam> param = it->second;
    connectCallback_.erase(it);
    auto task = [cmdId, param, state, mechInfo]() {
        napi_handle_scope scope;
        napi_status res = napi_open_handle_scope(param->env, &scope);
        if (res != napi_ok || scope == nullptr) {
            HILOGE("open handle scope failed!");
            return;
        }

        napi_value jsEvent;
        napi_create_object(param->env, &jsEvent);

        napi_value jsState;
        napi_create_int32(param->env, static_cast<int32_t>(state), &jsState);
        napi_set_named_property(param->env, jsEvent, "state", jsState);

        napi_value jsMechInfo;
        napi_create_object(param->env, &jsMechInfo);
        napi_value jsMechId;
        napi_value jsMechType;
        napi_value jsMechName;
        napi_create_int32(param->env, mechInfo->mechId, &jsMechId);
        napi_create_int32(param->env, static_cast<int32_t>(mechInfo->mechType), &jsMechType);
        napi_create_string_utf8(param->env, mechInfo->mechName.c_str(), NAPI_AUTO_LENGTH, &jsMechName);
        napi_set_named_property(param->env, jsMechInfo, "mechId", jsMechId);
        napi_set_named_property(param->env, jsMechInfo, "mechDeviceType", jsMechType);
        napi_set_named_property(param->env, jsMechInfo, "mechName", jsMechName);
        napi_set_named_property(param->env, jsEvent, "mechInfo", jsMechInfo);

        napi_status status = napi_resolve_deferred(param->env, param->deferred, jsEvent);
        if (status != napi_ok) {
            HILOGI("Promise Fulfillment failed for cmdId: %{public}s", cmdId.c_str());
        }
        napi_close_handle_scope(param->env, scope);
    };
    napi_send_event(param->env, task, napi_eprio_high, "MechbodyTask");
    return ERR_OK;
}

napi_value JsMechManagerService::CreateBatteryLevelEvent(napi_env env, int32_t mechId,
    int32_t batteryLevel, bool isCharging)
{
    napi_value jsEvent;
    napi_create_object(env, &jsEvent);

    napi_value jsMechId;
    napi_create_int32(env, mechId, &jsMechId);
    napi_set_named_property(env, jsEvent, "mechId", jsMechId);

    napi_value jsBatteryLevel;
    napi_create_int32(env, batteryLevel, &jsBatteryLevel);
    napi_set_named_property(env, jsEvent, "batteryLevel", jsBatteryLevel);

    napi_value jsIsCharging;
    napi_get_boolean(env, isCharging, &jsIsCharging);
    napi_set_named_property(env, jsEvent, "isCharging", jsIsCharging);
    return jsEvent;
}

int32_t JsMechManagerService::BatteryLevelChangeCallbackInvoke(
    const int32_t &mechId, const int32_t &batteryLevel, const bool &isCharging)
{
    std::set<CallbackFunctionInfo> callbackSet;
    {
        std::lock_guard<std::mutex> lock(batteryLevelCallbackMutex_);
        auto it = batteryLevelCallback_.find(mechId);
        if (it == batteryLevelCallback_.end()) {
            HILOGI("No battery callback found for mechId: %{public}d", mechId);
            return ERR_OK;
        }
        callbackSet = it->second;
    }
    HILOGI("battery callback count for mechId %{public}d: %{public}zu", mechId, callbackSet.size());
    for (const auto &item : callbackSet) {
        auto task = [item, mechId, batteryLevel, isCharging]() {
            napi_handle_scope scope;
            napi_status res = napi_open_handle_scope(item.env, &scope);
            if (res != napi_ok || scope == nullptr) {
                HILOGE("open handle scope failed!");
                return;
            }

            napi_value jsEvent = CreateBatteryLevelEvent(item.env, mechId, batteryLevel, isCharging);

            if (!IsCallbackAlive(GetInstance().batteryLevelCallbackMutex_,
                GetInstance().batteryLevelCallback_, mechId, item)) {
                HILOGI("batteryLevel callback unregistered, skip");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value callback = nullptr;
            napi_status getRefStatus = napi_get_reference_value(item.env, item.callbackRef, &callback);
            if (getRefStatus != napi_ok || callback == nullptr) {
                HILOGE("get callback reference failed!");
                napi_close_handle_scope(item.env, scope);
                return;
            }

            napi_value global;
            napi_get_global(item.env, &global);

            napi_value result;
            napi_call_function(item.env, global, callback, 1, &jsEvent, &result);

            napi_close_handle_scope(item.env, scope);
        };
        napi_send_event(item.env, task, napi_eprio_high, "MechbodyTask");
    }
    return ERR_OK;
}
} // namespace MechManager
} // namespace OHOS