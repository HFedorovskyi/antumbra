#ifndef ANTUMBRA_PREFS_H
#define ANTUMBRA_PREFS_H

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

/*
 * All PreferenceBundle classes are registered at constructor time via
 * objc_allocateClassPair() with zero static @implementation records,
 * zero CFConstantString (@"...") literals, and zero ObjC blocks, avoiding
 * Procursus clang-16 missing BIND_AUTH relocations on arm64e (iOS 16-18).
 */

@interface NSObject (AntumbraPrefsRuntime)
+ (instancetype)preferenceSpecifierNamed:(NSString *)title
                                  target:(id)target
                                     set:(SEL)set
                                     get:(SEL)get
                                  detail:(Class)detail
                                    cell:(NSInteger)cell
                                    edit:(Class)edit;
+ (instancetype)groupSpecifierWithName:(NSString *)name;
- (void)setProperty:(id)property forKey:(NSString *)key;
- (id)propertyForKey:(NSString *)key;
- (void)setValues:(NSArray *)values titles:(NSArray *)titles;
- (void)setButtonAction:(SEL)action;
- (void)setSpecifiers:(NSArray *)specifiers;
- (void)reloadSpecifiers;
- (void)reloadSpecifier:(id)specifier animated:(BOOL)animated;
- (id)specifierAtIndexPath:(NSIndexPath *)indexPath;
- (UITableView *)table;
- (void)showController:(UIViewController *)controller animate:(BOOL)animate;
- (id)parentController;
- (void)setParentController:(id)parent;
- (id)rootController;
- (void)setRootController:(id)root;
- (id)specifier;
- (void)setSpecifier:(id)specifier;
- (id)defaultWorkspace;
- (NSArray *)allInstalledApplications;
- (NSString *)applicationIdentifier;
- (NSString *)applicationType;
- (NSURL *)bundleURL;
- (NSURL *)dataContainerURL;
- (NSString *)localizedName;
@end

#endif
