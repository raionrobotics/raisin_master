// Copyright (c) 2026 Raion Robotics Inc.
//
// Any unauthorized copying, alteration, distribution, transmission,
// performance, display or use of this material is prohibited.
//
// All rights reserved.

// STL
#include <cmath>
#include <filesystem>

// internal
#include "raisin_heightmap_example_controller/raisin_heightmap_example_controller.hpp"
#include "raisin_util/raisin_directories.hpp"
#include "raisin_util/time.hpp"

namespace raisin
{

namespace controller
{

namespace
{

// The package folder name, set in CMakeLists.txt.
constexpr char PACKAGE[] = PACKAGE_NAME;

// Reads one value per line, as numpy.savetxt writes mean<N>.csv and var<N>.csv.
bool readColumn(const std::filesystem::path& path, int size, Eigen::VectorXf& values) {
  std::ifstream file(path);
  std::string line;
  values.setZero(size);
  for (int i = 0; i < size; ++i) {
    if (!std::getline(file, line)) {
      return false;
    }
    try {
      values[i] = std::stof(line);
    } catch (const std::exception&) {
      return false;
    }
  }
  return true;
}

} // namespace

RaisinHeightmapExampleController::RaisinHeightmapExampleController(raisim::World& worldHub,
  raisim::RaisimServer& serverHub, raisim::World& worldSim, raisim::RaisimServer& serverSim,
  GlobalResource& globalResource)
    : Controller(PACKAGE, worldHub, serverHub, worldSim, serverSim, globalResource),
      param_(paramRoot_[PACKAGE]) {
  param_.loadFromPackageParameterFile(PACKAGE);
}

bool RaisinHeightmapExampleController::create() {
  controlDt_ = param_("control_dt");
  actionScale_ = param_("action_scale");
  nominalBaseHeight_ = param_("nominal_base_height");
  const Eigen::VectorXd nominalJoints = param_("nominal_joint_position");
  if (robotHub_->getDOF() != JOINT_DIM + 6 || nominalJoints.size() != JOINT_DIM) {
    RSWARN(PACKAGE << ": the robot and nominal_joint_position must have " << JOINT_DIM << " joints")
    return false;
  }
  nominalJoints_ = nominalJoints;
  pGain_.setZero(robotHub_->getDOF());
  dGain_.setZero(robotHub_->getDOF());
  pGain_.tail(JOINT_DIM).setConstant(double(param_("p_gain")));
  dGain_.tail(JOINT_DIM).setConstant(double(param_("d_gain")));
  pTarget_.setZero(robotHub_->getGeneralizedCoordinateDim());
  dTarget_.setZero(robotHub_->getDOF());

  // Policy files: convert the RaisimGymTorch output with resource/pt_to_txt.py.
  const std::filesystem::path dir =
    std::filesystem::path(getResourceDirectory(PACKAGE)) / std::string(param_("policy_dir"));
  if (!std::filesystem::exists(dir / "actor.txt") ||
      !readColumn(dir / "mean.csv", OBS_DIM, obsMean_) ||
      !readColumn(dir / "var.csv", OBS_DIM, obsVar_)) {
    RSWARN(PACKAGE << ": policy files in " << dir.string() << " are missing or incomplete")
    return false;
  }
  actor_.setSize(OBS_DIM, JOINT_DIM, {128, 128});
  actor_.readParamFromTxt((dir / "actor.txt").string());
  obs_.setZero(OBS_DIM);
  return true;
}

bool RaisinHeightmapExampleController::init() {
  // The grid_mapping plugin keeps the terrain around the robot in this height map.
  // The iekf plugin estimates the base state, so the base and the map share one frame.
  worldHub_.lockMutex();
  heightMap_ =
    dynamic_cast<raisim::HeightMap*>(worldHub_.getObject(std::string(param_("height_map_name"))));
  worldHub_.unlockMutex();
  if (!heightMap_) {
    RSWARN(PACKAGE << ": height map " << std::string(param_("height_map_name"))
                   << " not found, using nominal_base_height for every height")
  }

  robotHub_->lockMutex();
  robotHub_->getState(gc_, gv_);
  robotHub_->setControlMode(raisim::ControlMode::PD_PLUS_FEEDFORWARD_TORQUE);
  robotHub_->setPdGains(pGain_, dGain_);
  robotHub_->setGeneralizedForce(Eigen::VectorXd::Zero(gv_.size()));
  robotHub_->setPdTarget(gc_, Eigen::VectorXd::Zero(gv_.size()));
  robotHub_->unlockMutex();

  jointTarget_ = gc_.tail(JOINT_DIM);
  lastControlTime_ = 0.;
  return true;
}

bool RaisinHeightmapExampleController::reset() {
  return init();
}

bool RaisinHeightmapExampleController::advance() {
  // advance() is called faster than the policy runs. NodeClock follows the simulation or
  // replay time, and the steady clock on the robot. A replay seek can move it back.
  const double now = 1e-9 * NodeClock::now().time_since_epoch().count();
  const double elapsed = now - lastControlTime_;
  if (elapsed >= 0. && elapsed < controlDt_) {
    return true;
  }
  lastControlTime_ = now;

  updateObservation();
  updateAction();

  pTarget_ = gc_;
  pTarget_.tail(JOINT_DIM) = jointTarget_;
  dTarget_.setZero(); // joint velocity target
  robotHub_->lockMutex();
  robotHub_->setPdTarget(pTarget_, dTarget_);
  robotHub_->unlockMutex();
  return true;
}

void RaisinHeightmapExampleController::updateObservation() {
  raisim::Mat<3, 3> baseRot;
  robotHub_->lockMutex();
  robotHub_->getState(gc_, gv_);
  robotHub_->getBaseOrientation(baseRot);
  robotHub_->unlockMutex();
  const Eigen::Matrix3d rot = baseRot.e();

  // Same order as the training environment.
  Eigen::VectorXd obs(OBS_DIM);
  {
    std::lock_guard<std::mutex> lock(commandMutex_);
    obs.segment<3>(0) = command_;
  }
  obs.segment<3>(3) = rot.row(2).transpose(); // gravity direction in the body frame
  obs.segment<JOINT_DIM>(6) = gc_.tail(JOINT_DIM);
  obs.segment<3>(18) = rot.transpose() * gv_.head<3>(); // body linear velocity
  obs.segment<3>(21) = rot.transpose() * gv_.segment<3>(3); // body angular velocity
  obs.segment<JOINT_DIM>(24) = gv_.tail(JOINT_DIM);

  // Base height above the terrain on a grid that turns with the heading only.
  const double yaw = std::atan2(rot(1, 0), rot(0, 0));
  const double c = std::cos(yaw), s = std::sin(yaw);
  int k = 36;
  if (heightMap_)
    heightMap_->lockMutex();
  for (double dx : SCAN_X) {
    for (double dy : SCAN_Y) {
      const double height =
        heightMap_ ? heightMap_->getHeight(gc_[0] + c * dx - s * dy, gc_[1] + s * dx + c * dy)
                   : NAN;
      // Unknown terrain: assume flat ground below the nominal stance.
      obs[k++] = std::isnan(height) ? nominalBaseHeight_ : gc_[2] - height;
    }
  }
  if (heightMap_)
    heightMap_->unlockMutex();

  // RaisimGymTorch normalization: (obs - mean) / sqrt(var + 1e-8)
  obs_ = ((obs.cast<float>() - obsMean_).array() / (obsVar_.array() + 1e-8f).sqrt()).matrix();
}

void RaisinHeightmapExampleController::updateAction() {
  const Eigen::VectorXf action = actor_.forward(obs_);
  jointTarget_ = nominalJoints_ + actionScale_ * action.cast<double>();
}

void RaisinHeightmapExampleController::commandCallback(
  const raisin_interfaces::msg::Command::SharedPtr msg) {
  std::lock_guard<std::mutex> lock(commandMutex_);
  command_ << msg->x_vel, msg->y_vel, msg->yaw_rate;
}

extern "C" Controller* create(raisim::World& worldHub, raisim::RaisimServer& serverHub,
  raisim::World& worldSim, raisim::RaisimServer& serverSim, GlobalResource& globalResource) {
  return new RaisinHeightmapExampleController(
    worldHub, serverHub, worldSim, serverSim, globalResource);
}

extern "C" void destroy(Controller* p) {
  delete p;
}

} // namespace controller

} // namespace raisin
